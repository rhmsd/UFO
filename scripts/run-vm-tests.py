#!/usr/bin/env python3
"""Stdlib-only Uxer SSE VM test runner for UFO SoftwareFactory Stage 6 validation.

Syncs the candidate UFO worktree into an isolated directory inside the target
Hyper-V VM (default: inTest) over the Uxer MCP SSE server, provisions/reuses an
isolated Python virtualenv inside the VM (default: C:\\SF\\ufo-venv), and runs
UFO's offline pytest suites without installing any Python packages or leaving
cache/temp artifacts on the host machine.

Uses only the Python 3.10+ standard library so bare host Python 3.13 can invoke
it directly inside isolated Stage 6 worktrees.

Package feed / proxy note:
  Inside managed Microsoft networks where direct PyPI access is restricted,
  configure pip inside the VM (e.g. %APPDATA%\\pip\\pip.ini or
  C:\\ProgramData\\pip\\pip.ini) or pass --pip-index-url / UFO_VM_PIP_INDEX_URL
  pointing to an approved Azure Artifacts PyPI upstream feed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import io
import json
import os
import queue
import re
import socket
import sys
import threading
import time
import urllib.parse
import uuid
import zipfile
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_VM_NAME = "inTest"
DEFAULT_PORT = 8769
DEFAULT_VM_ROOT = Path(r"C:\VM")
DEFAULT_REMOTE_WORK_ROOT = r"C:\SF\ufo-work"
DEFAULT_REMOTE_VENV = r"C:\SF\ufo-venv"
DEFAULT_VM_BOOTSTRAP_PYTHON = r"C:\projects\uxer\.venv\Scripts\python.exe"
DEFAULT_UPLOAD_CHUNK_BYTES = 2 * 1024 * 1024  # 2 MiB raw bytes per uxer_file call

DEFAULT_LLM_PROXY_TOKEN_ENV = "FACTORY_LLM_PROXY_TOKEN"
DEFAULT_LLM_MODEL = "gpt-6-sol-20260922"
GUEST_UFO_AGENTS_CONFIG_REL = "config/ufo/agents.yaml"
GUEST_GALAXY_AGENT_CONFIG_REL = "config/galaxy/agent.yaml"
REDACTED_PLACEHOLDER = "<REDACTED>"

VENV_DEPS_STAMP_FILE = ".ufo-deps-hash"
VENV_SCHEMA_VERSION = "ufo-vm-venv-v1"

# Lean, deterministic offline test dependency set installed ONLY inside the VM
# venv (C:\SF\ufo-venv). Deliberately excludes heavy ML/cloud packages from
# requirements.txt (sentence-transformers, torch, faiss-cpu, langchain_huggingface,
# azure-*, msal, anthropic) that are unused by UFO's offline suites.
UFO_VM_TEST_REQUIREMENTS: tuple[str, ...] = (
    "pytest>=8.3,<10",
    "pytest-asyncio>=0.25,<2",
    "httpx>=0.27,<1",
    "PyYAML==6.0.1",
    "pydantic==2.11.7",
    "flask==3.0.0",
    "fastapi==0.116.1",
    "uvicorn==0.35.0",
    "websockets==12.0",
    "fastmcp==2.11.3",
    "requests==2.32.5",
    "Pillow==11.3.0",
    "colorama==0.4.6",
    "rich==14.1.0",
    "art==6.1",
    "openai==1.66.2",
    "gradio_client==1.12.1",
    "langchain==0.3.27",
    "langchain_community==0.3.29",
    "matplotlib==3.10.7",
    "networkx>=3.0,<4",
    "pandas>=2.2,<3",
    "html2text==2024.2.26",
    "psutil==5.9.8",
    "jsonschema==4.25.1",
    "PyPDF2==3.0.1",
    # Pin pywin32==310 because it bundles mfc140u.dll required by pywinauto's
    # win32ui import on clean Windows 11 VMs without VC++ Redistributable.
    "pywin32==310",
    "comtypes==1.2.0",
    "pywinauto==0.6.8",
    "uiautomation==2.0.18",
    "pyautogui==0.9.54",
)

# Modules smoke-checked to confirm an existing VM venv is healthy before reuse.
VENV_SMOKE_IMPORTS: tuple[str, ...] = (
    "pytest",
    "pytest_asyncio",
    "httpx",
    "yaml",
    "pydantic",
    "flask",
    "fastapi",
    "uvicorn",
    "websockets",
    "fastmcp",
    "requests",
    "PIL",
    "colorama",
    "rich",
    "art",
    "openai",
    "gradio_client",
    "langchain",
    "langchain_community",
    "matplotlib",
    "networkx",
    "pandas",
    "html2text",
    "psutil",
    "jsonschema",
    "PyPDF2",
    "pywinauto",
    "pyautogui",
)

# Offline pytest suites. `security-ws` MUST always execute in its own pytest
# process because test_ws_role_spoof.py and test_ws_shared_handler_isolation.py
# install module-level sys.modules stubs at import time.
SUITES: dict[str, tuple[str, ...]] = {
    "security-ws": ("tests/security",),
    "security-core": (
        "tests/test_server_url_ssrf.py",
        "tests/test_url_security.py",
        "tests/test_prompt_sanitizer.py",
        "tests/test_cli_mcp_server_security.py",
        "tests/test_linux_mcp_command_policy.py",
        "tests/test_save_path_validation.py",
        "tests/test_shell_client_path_validation.py",
        "tests/test_app_agent_confirmation.py",
    ),
    "aip": ("tests/aip",),
    "unit": (
        "tests/unit/test_constellation_aip_migration.py",
        "tests/unit/galaxy/session/test_observer_modular_structure.py",
        "tests/unit/schema/test_automatic_id_assignment.py",
        "tests/unit/schema/test_list_dict_compatibility.py",
        "tests/unit/schema/test_optional_fields.py",
        "tests/config/test_migration.py",
        "tests/config/test_validation.py",
    ),
    "webui": ("tests/galaxy/webui/test_server_credentials.py",),
}

SUITE_ORDER: tuple[str, ...] = (
    "security-ws",
    "security-core",
    "aip",
    "unit",
    "webui",
)

# Directories excluded at any depth when archiving the candidate UFO worktree.
# Note: galaxy/webui/frontend/dist and its nested assets/ directory are
# intentionally preserved because they are tracked in Git and mounted by
# galaxy/webui/server.py at import time.
EXCLUDE_DIRS: frozenset[str] = frozenset({
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "vectordb",
    ".vscode",
    ".ipynb_checkpoints",
    ".vite",
    "build",
    "vm-files",
    "_deploy_staging",
})

# Top-level repository directories excluded only at the repository root
# (never excluding nested folders like galaxy/webui/frontend/dist/assets or
# tests/logs).
EXCLUDE_ROOT_DIRS: frozenset[str] = frozenset({
    "documents",
    "assets",
    "logs",
    "tasks",
    "backup",
    "datas",
    "_datas",
    "datasUFO",
})

EXCLUDE_EXTENSIONS: frozenset[str] = frozenset({".pyc", ".pyo"})

# Exact repository-relative secret/local config files excluded from archives.
EXCLUDE_SECRET_FILES: frozenset[str] = frozenset({
    "ufo/config/config.yaml",
    "ufo/config/config_llm.yaml",
})

_SAFE_VM_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SAFE_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SAFE_LLM_MODEL_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")
_SAFE_PYTEST_FILTER_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]():/ ]+$")
_SAFE_PYTEST_TARGET_RE = re.compile(r"^[A-Za-z0-9_.\-/\\:\[\]]+$")
_PYTEST_SUMMARY_RE = re.compile(
    r"(?:^|\n)([^\n]*\b(?:passed|failed|error|errors|skipped|xfailed|xpassed|no tests ran)\b[^\n]*)\s*$",
    re.IGNORECASE,
)


class VmTestRunnerError(RuntimeError):
    """Base error for UFO VM test runner failures."""


class EndpointResolutionError(VmTestRunnerError):
    """Raised when the target VM SSE endpoint cannot be resolved."""


class HealthCheckError(VmTestRunnerError):
    """Raised when the VM Uxer HTTP /health check fails."""


class McpProtocolError(VmTestRunnerError):
    """Raised on SSE transport or MCP JSON-RPC protocol errors."""


class VenvSetupError(VmTestRunnerError):
    """Raised when creating or updating the isolated VM virtualenv fails."""


class LlmProxyConfigError(VmTestRunnerError):
    """Raised when opt-in LLM proxy configuration is invalid or incomplete."""


class LlmProxyCheckError(VmTestRunnerError):
    """Raised when the in-VM LLM proxy reachability/config check fails."""


class RemoteTestFailure(VmTestRunnerError):
    """Raised when remote pytest execution fails inside the VM."""


@dataclass(frozen=True)
class EndpointResolution:
    """Resolved Uxer SSE endpoint and provenance metadata."""

    vm_name: str
    sse_url: str
    health_url: str
    source: str
    api_key: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class LlmProxyConfig:
    """Opt-in host-side OpenAI-compatible CloudGPT proxy settings for guest runs."""

    base_url: str
    models_url: str
    token_env: str
    token: str = field(repr=False)
    model: str
    source: str

    def __str__(self) -> str:
        return (
            f"LlmProxyConfig(base_url={self.base_url!r}, model={self.model!r}, "
            f"token_env={self.token_env!r}, token={REDACTED_PLACEHOLDER!r}, "
            f"source={self.source!r})"
        )


@dataclass(frozen=True)
class SuiteInvocation:
    """One isolated pytest process invocation inside the VM."""

    name: str
    targets: tuple[str, ...]


@dataclass(frozen=True)
class ArchiveSummary:
    """Metadata about the packaged in-memory worktree zip archive."""

    file_count: int
    excluded_count: int
    zip_bytes_len: int


def compute_venv_deps_hash(
    requirements: Sequence[str] = UFO_VM_TEST_REQUIREMENTS,
    schema_version: str = VENV_SCHEMA_VERSION,
) -> str:
    """Compute a deterministic SHA-256 stamp for the VM virtualenv dependencies."""
    h = hashlib.sha256()
    h.update(f"{schema_version}\n".encode("utf-8"))
    for req in requirements:
        h.update(f"{req.strip()}\n".encode("utf-8"))
    return h.hexdigest()


def normalize_sse_url(raw_url: str) -> str:
    """Normalize and validate an HTTP(S) Uxer SSE endpoint URL."""
    url = raw_url.strip()
    if not url:
        raise EndpointResolutionError("SSE URL is empty.")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise EndpointResolutionError(
            f"Invalid Uxer SSE URL '{raw_url}': expected http(s)://<host>:<port>/sse"
        )
    path = parsed.path or "/sse"
    if path == "/":
        path = "/sse"
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, ""))


def health_url_from_sse(sse_url: str) -> str:
    """Derive the HTTP /health URL from a normalized SSE URL."""
    parsed = urllib.parse.urlsplit(sse_url)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "/health", "", ""))


def _validate_vm_name(vm_name: str) -> str:
    cleaned = vm_name.strip()
    if not cleaned or ".." in cleaned or not _SAFE_VM_NAME_RE.match(cleaned):
        raise EndpointResolutionError(
            f"Invalid VM name '{vm_name}': use alphanumerics, '.', '_', or '-' only."
        )
    return cleaned


def _read_endpoint_json(
    endpoint_path: Path,
) -> tuple[str | None, str | None, str | None, str | None]:
    """Return (raw_url, health_url, api_key, diagnostic_error) from endpoint.json."""
    if not endpoint_path.is_file():
        return None, None, None, f"not found ({endpoint_path})"
    try:
        data = json.loads(endpoint_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return None, None, None, f"failed to parse {endpoint_path}: {exc}"
    if not isinstance(data, dict):
        return None, None, None, f"expected JSON object in {endpoint_path}"

    raw_key = data.get("api_key")
    api_key = raw_key if isinstance(raw_key, str) and raw_key else None

    raw_health = data.get("healthUrl")
    health_url = (
        raw_health.strip()
        if isinstance(raw_health, str) and raw_health.strip()
        else None
    )

    raw_url = data.get("url")
    if isinstance(raw_url, str) and raw_url.strip():
        return raw_url.strip(), health_url, api_key, None

    raw_ip = data.get("ip")
    if isinstance(raw_ip, str) and raw_ip.strip():
        port = data.get("port", DEFAULT_PORT)
        return f"http://{raw_ip.strip()}:{port}/sse", health_url, api_key, None

    return None, health_url, api_key, f"missing 'url' or 'ip' in {endpoint_path}"


def resolve_vm_endpoint(
    vm_name: str | None = None,
    cli_url: str | None = None,
    env: Mapping[str, str] | None = None,
    vm_root: Path = DEFAULT_VM_ROOT,
) -> EndpointResolution:
    """Resolve the target VM's Uxer SSE endpoint in strict priority order.

    Priority:
      1. ``--url`` CLI argument
      2. ``UXER_VM_URL`` environment variable (fallback: ``UXER_TEST_VM_URL``)
      3. ``C:\\VM\\<vm>\\endpoint.json`` (fallback: ``C:\\VM\\<vm>-endpoint.json``)
    """
    env_map = os.environ if env is None else env
    resolved_vm = _validate_vm_name(
        vm_name
        or env_map.get("UXER_VM_NAME")
        or env_map.get("UXER_TEST_VM_NAME")
        or DEFAULT_VM_NAME
    )

    # 1. --url CLI argument
    if cli_url and cli_url.strip():
        sse_url = normalize_sse_url(cli_url)
        return EndpointResolution(
            vm_name=resolved_vm,
            sse_url=sse_url,
            health_url=health_url_from_sse(sse_url),
            source="--url",
        )

    # 2. UXER_VM_URL (or UXER_TEST_VM_URL fallback)
    for env_key in ("UXER_VM_URL", "UXER_TEST_VM_URL"):
        env_url = env_map.get(env_key, "").strip()
        if env_url:
            sse_url = normalize_sse_url(env_url)
            return EndpointResolution(
                vm_name=resolved_vm,
                sse_url=sse_url,
                health_url=health_url_from_sse(sse_url),
                source=f"env:{env_key}",
            )

    checked: list[str] = [
        "1. --url (not provided)",
        "2. env:UXER_VM_URL / env:UXER_TEST_VM_URL (not set)",
    ]

    # 3. C:\VM\<vm>\endpoint.json or C:\VM\<vm>-endpoint.json
    endpoint_candidates = [
        vm_root / resolved_vm / "endpoint.json",
        vm_root / f"{resolved_vm}-endpoint.json",
    ]
    for candidate in endpoint_candidates:
        ep_url, ep_health, ep_api_key, ep_diag = _read_endpoint_json(candidate)
        if ep_url:
            sse_url = normalize_sse_url(ep_url)
            resolved_health = health_url_from_sse(sse_url)
            if ep_health:
                parsed_health = urllib.parse.urlsplit(ep_health)
                if parsed_health.scheme in ("http", "https") and parsed_health.netloc:
                    resolved_health = ep_health
            return EndpointResolution(
                vm_name=resolved_vm,
                sse_url=sse_url,
                health_url=resolved_health,
                source=str(candidate),
                api_key=ep_api_key,
            )
        checked.append(f"3. {candidate} ({ep_diag})")

    details = "\n  - ".join(checked)
    raise EndpointResolutionError(
        f"Could not resolve Uxer SSE endpoint for VM '{resolved_vm}'. Checked:\n"
        f"  - {details}\n"
        f"Remediation: pass --url http://<vm-ip>:8769/sse, set UXER_VM_URL, or "
        f"ensure {vm_root / resolved_vm / 'endpoint.json'} exists with a valid 'url' or 'ip'."
    )


def _is_excluded_dir_name(name: str, *, at_repo_root: bool = False) -> bool:
    if name in EXCLUDE_DIRS or name.endswith(".egg-info"):
        return True
    if at_repo_root and name in EXCLUDE_ROOT_DIRS:
        return True
    return False


def is_excluded_path(rel_path: Path | str) -> bool:
    """Return True if a repository-relative path must be excluded from the VM archive.

    Strictly excludes VCS/cache/dependency/media directories (.git, __pycache__,
    .pytest_cache, node_modules, vectordb, top-level assets/documents, etc.) and
    local secret/config files (config/*/agents.yaml, config/*/agent.yaml,
    ufo/config/config.yaml, ufo/config/config_llm.yaml, and .env*).
    """
    path = Path(rel_path)
    parts = tuple(p for p in path.parts if p not in ("", "."))
    if not parts:
        return True

    for idx, part in enumerate(parts[:-1]):
        if _is_excluded_dir_name(part, at_repo_root=(idx == 0)):
            return True

    name = parts[-1]
    if _is_excluded_dir_name(name, at_repo_root=(len(parts) == 1)):
        return True

    lower_name = name.lower()
    if Path(lower_name).suffix in EXCLUDE_EXTENSIONS:
        return True

    # Exclude all .env* files anywhere in the tree (.env, .env.local, etc.)
    if lower_name == ".env" or lower_name.startswith(".env"):
        return True

    lower_parts = tuple(p.lower() for p in parts)
    posix_lower = "/".join(lower_parts)

    # Exact secret config files
    if posix_lower in EXCLUDE_SECRET_FILES:
        return True

    # config/*/agents.yaml and config/*/agent.yaml (keep *.template files!)
    if (
        len(lower_parts) == 3
        and lower_parts[0] == "config"
        and lower_parts[2] in ("agents.yaml", "agent.yaml")
    ):
        return True

    return False


def package_worktree(repo_root: Path) -> tuple[bytes, ArchiveSummary]:
    """Package the candidate UFO worktree into an in-memory compressed zip archive."""
    root = Path(repo_root).resolve()
    if not root.is_dir():
        raise VmTestRunnerError(f"Repository root does not exist: {root}")

    buf = io.BytesIO()
    file_count = 0
    excluded_count = 0

    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for dirpath, dirnames, filenames in os.walk(root):
            rel_dir = Path(dirpath).relative_to(root)
            at_repo_root = rel_dir == Path(".")

            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                if _is_excluded_dir_name(d, at_repo_root=at_repo_root):
                    excluded_count += 1
                else:
                    kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                rel = fname if str(rel_dir) == "." else (rel_dir / fname)
                rel_path = Path(rel)
                if is_excluded_path(rel_path):
                    excluded_count += 1
                    continue
                full_path = Path(dirpath) / fname
                if not full_path.is_file():
                    continue
                zf.write(full_path, rel_path.as_posix())
                file_count += 1

    if file_count == 0:
        raise VmTestRunnerError(f"Worktree packaging found 0 files under {root}")

    raw = buf.getvalue()
    return raw, ArchiveSummary(
        file_count=file_count,
        excluded_count=excluded_count,
        zip_bytes_len=len(raw),
    )


def parse_sse_stream(byte_lines: Iterable[bytes]) -> Iterator[tuple[str, str]]:
    """Parse raw SSE byte lines into (event_type, data) tuples."""
    event_type = ""
    data_lines: list[str] = []

    for raw_line in byte_lines:
        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
        if line == "":
            if data_lines:
                yield (event_type or "message", "\n".join(data_lines))
                event_type = ""
                data_lines = []
            continue
        if line.startswith(":"):
            continue
        field, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]
        if field == "event":
            event_type = value
        elif field == "data":
            data_lines.append(value)

    if data_lines:
        yield (event_type or "message", "\n".join(data_lines))


def _open_http_connection(url: str, timeout: float) -> tuple[http.client.HTTPConnection, str]:
    """Create an HTTP(S)Connection and return (connection, request_target)."""
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname
    if not host:
        raise McpProtocolError(f"URL has no hostname: {url}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"
    if parsed.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    return conn, target


def check_health(
    health_url: str,
    timeout: float = 10.0,
    api_key: str | None = None,
) -> dict[str, Any]:
    """Perform HTTP GET /health against the VM's Uxer server."""
    headers = {"Accept": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    conn: http.client.HTTPConnection | None = None
    try:
        conn, target = _open_http_connection(health_url, timeout=timeout)
        conn.request("GET", target, headers=headers)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
    except (OSError, http.client.HTTPException) as exc:
        raise HealthCheckError(
            f"VM Uxer health check failed at {health_url}: {exc}. "
            "Verify the inTest Hyper-V VM is running, port 8769 is reachable, "
            "and C:\\VM\\inTest\\endpoint.json has the current IP."
        ) from exc
    finally:
        if conn is not None:
            conn.close()

    if resp.status != 200:
        raise HealthCheckError(
            f"VM Uxer health check returned HTTP {resp.status} at {health_url}: {body[:300]}"
        )
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        raise HealthCheckError(
            f"VM Uxer health check returned invalid JSON from {health_url}: {exc}"
        ) from exc
    if not isinstance(payload, dict) or payload.get("status") != "ok":
        raise HealthCheckError(
            f"VM Uxer health check reported unhealthy payload from {health_url}: {payload!r}"
        )
    return payload


class McpSseClient:
    """Minimal stdlib-only MCP client over HTTP SSE transport."""

    def __init__(
        self,
        sse_url: str,
        connect_timeout: float = 15.0,
        sse_read_timeout: float = 420.0,
        api_key: str | None = None,
    ) -> None:
        self.sse_url = sse_url
        self.connect_timeout = connect_timeout
        self.sse_read_timeout = sse_read_timeout
        self.api_key = api_key

        self._sse_conn: http.client.HTTPConnection | None = None
        self._sse_resp: http.client.HTTPResponse | None = None
        self._reader_thread: threading.Thread | None = None
        self._endpoint_ready = threading.Event()
        self._post_url: str | None = None
        self._stream_error: Exception | None = None
        self._closed = False

        self._lock = threading.Lock()
        self._next_id = 0
        self._pending: dict[int, queue.Queue[dict[str, Any] | Exception]] = {}

    def __enter__(self) -> McpSseClient:
        self.connect()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _auth_headers(self) -> dict[str, str]:
        if self.api_key:
            return {"Authorization": f"Bearer {self.api_key}"}
        return {}

    def connect(self) -> dict[str, Any]:
        """Open GET /sse, receive session endpoint, and perform MCP initialize handshake."""
        headers = {
            "Accept": "text/event-stream",
            "Cache-Control": "no-cache",
            **self._auth_headers(),
        }
        try:
            conn, target = _open_http_connection(self.sse_url, timeout=self.connect_timeout)
            self._sse_conn = conn
            conn.request("GET", target, headers=headers)
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException) as exc:
            self.close()
            raise McpProtocolError(f"Failed to open SSE stream at {self.sse_url}: {exc}") from exc

        if resp.status != 200:
            body = resp.read(512).decode("utf-8", errors="replace")
            self.close()
            raise McpProtocolError(
                f"SSE stream at {self.sse_url} returned HTTP {resp.status}: {body}"
            )

        self._sse_resp = resp
        if conn.sock is not None:
            conn.sock.settimeout(self.sse_read_timeout)

        self._reader_thread = threading.Thread(
            target=self._read_loop,
            name="ufo-mcp-sse-reader",
            daemon=True,
        )
        self._reader_thread.start()

        if not self._endpoint_ready.wait(timeout=self.connect_timeout):
            self.close()
            raise McpProtocolError(
                f"Timed out after {self.connect_timeout}s waiting for SSE 'endpoint' event from {self.sse_url}"
            )
        if self._stream_error is not None:
            err = self._stream_error
            self.close()
            raise McpProtocolError(f"SSE stream failed before endpoint ready: {err}") from err
        if not self._post_url:
            self.close()
            raise McpProtocolError(
                f"SSE stream from {self.sse_url} closed without sending an endpoint"
            )

        init_result = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "ufo-vm-test-runner", "version": "1.0.0"},
            },
            timeout=self.connect_timeout,
        )
        self.notify("notifications/initialized")
        return init_result

    def _iter_response_lines(self) -> Iterator[bytes]:
        assert self._sse_resp is not None
        while not self._closed:
            line = self._sse_resp.readline()
            if not line:
                break
            yield line

    def _read_loop(self) -> None:
        try:
            for event_type, data in parse_sse_stream(self._iter_response_lines()):
                if self._closed:
                    break
                if event_type == "endpoint":
                    self._post_url = urllib.parse.urljoin(self.sse_url, data.strip())
                    self._endpoint_ready.set()
                elif event_type == "message":
                    self._handle_message_data(data)
        except Exception as exc:
            if not self._closed:
                self._stream_error = exc
        finally:
            self._endpoint_ready.set()
            if not self._closed:
                err = self._stream_error or McpProtocolError(
                    f"SSE stream from {self.sse_url} closed unexpectedly"
                )
                self._fail_all_pending(err)

    def _handle_message_data(self, data: str) -> None:
        stripped = data.strip()
        if not stripped:
            return
        try:
            msg = json.loads(stripped)
        except json.JSONDecodeError:
            return
        if not isinstance(msg, dict):
            return
        msg_id = msg.get("id")
        if msg_id is None:
            return
        with self._lock:
            waiter = self._pending.get(msg_id)
        if waiter is not None:
            waiter.put(msg)

    def _fail_all_pending(self, err: Exception) -> None:
        with self._lock:
            waiters = list(self._pending.values())
        for waiter in waiters:
            try:
                waiter.put_nowait(err)
            except queue.Full:
                pass

    def _post_jsonrpc(self, payload: dict[str, Any], timeout: float) -> dict[str, Any] | None:
        if not self._post_url:
            raise McpProtocolError("Cannot send JSON-RPC message before SSE endpoint is established.")
        body_bytes = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **self._auth_headers(),
        }
        conn: http.client.HTTPConnection | None = None
        try:
            conn, target = _open_http_connection(self._post_url, timeout=timeout)
            conn.request("POST", target, body=body_bytes, headers=headers)
            resp = conn.getresponse()
            resp_body = resp.read().decode("utf-8", errors="replace")
        except (OSError, http.client.HTTPException) as exc:
            raise McpProtocolError(
                f"Failed to POST JSON-RPC '{payload.get('method')}' to {self._post_url}: {exc}"
            ) from exc
        finally:
            if conn is not None:
                conn.close()

        if not (200 <= resp.status < 300):
            raise McpProtocolError(
                f"POST {self._post_url} for '{payload.get('method')}' returned HTTP {resp.status}: {resp_body[:300]}"
            )

        if resp_body.strip():
            try:
                inline = json.loads(resp_body)
                if isinstance(inline, dict) and inline.get("jsonrpc") == "2.0" and "id" in inline:
                    return inline
            except json.JSONDecodeError:
                pass
        return None

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        """Send a JSON-RPC notification (no id, no response awaited)."""
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._post_jsonrpc(payload, timeout=self.connect_timeout)

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        """Send a JSON-RPC request and await its matching response over SSE."""
        with self._lock:
            self._next_id += 1
            req_id = self._next_id
            waiter: queue.Queue[dict[str, Any] | Exception] = queue.Queue(maxsize=1)
            self._pending[req_id] = waiter

        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params

        try:
            inline_response = self._post_jsonrpc(payload, timeout=min(timeout, 30.0))
            if inline_response is not None:
                response: dict[str, Any] | Exception = inline_response
            else:
                try:
                    response = waiter.get(timeout=timeout)
                except queue.Empty as exc:
                    raise McpProtocolError(
                        f"Timed out after {timeout}s waiting for MCP response to '{method}' (id={req_id})"
                    ) from exc
        finally:
            with self._lock:
                self._pending.pop(req_id, None)

        if isinstance(response, Exception):
            raise McpProtocolError(f"MCP transport error during '{method}': {response}") from response

        if "error" in response and response["error"] is not None:
            err = response["error"]
            if isinstance(err, dict):
                code = err.get("code", "unknown")
                message = err.get("message", str(err))
                raise McpProtocolError(f"MCP JSON-RPC error ({code}) in '{method}': {message}")
            raise McpProtocolError(f"MCP JSON-RPC error in '{method}': {err}")

        result = response.get("result")
        if not isinstance(result, dict):
            raise McpProtocolError(f"MCP '{method}' returned non-object result: {result!r}")
        return result

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        """Invoke an MCP tool via tools/call and verify protocol-level success."""
        result = self.request(
            "tools/call",
            {"name": name, "arguments": arguments},
            timeout=timeout,
        )
        if result.get("isError"):
            content = result.get("content", [])
            raise McpProtocolError(f"MCP tool '{name}' returned isError=true: {content!r}")
        return result

    def close(self) -> None:
        """Close the SSE stream and unblock any pending waiters."""
        self._closed = True
        conn = self._sse_conn
        self._sse_conn = None
        if conn is not None:
            if conn.sock is not None:
                try:
                    conn.sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass
        self._endpoint_ready.set()
        self._fail_all_pending(McpProtocolError("MCP SSE client closed"))


def extract_tool_json(tool_result: dict[str, Any], tool_name: str = "tool") -> dict[str, Any]:
    """Extract and parse the JSON payload from an MCP CallToolResult's text content."""
    content = tool_result.get("content")
    if not isinstance(content, list):
        raise McpProtocolError(f"Tool '{tool_name}' result missing 'content' list: {tool_result!r}")

    text_fragments: list[str] = []
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
            text_fragments.append(item["text"])
            try:
                parsed = json.loads(item["text"])
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue

    preview = " | ".join(text_fragments)[:300]
    raise McpProtocolError(
        f"Tool '{tool_name}' did not return a valid JSON object in text content: {preview!r}"
    )


def validate_test_filter(test_filter: str) -> str:
    """Validate a pytest -k expression for safe cmd.exe forwarding."""
    cleaned = test_filter.strip()
    if not cleaned:
        raise ValueError("pytest -k filter must not be empty.")
    if not _SAFE_PYTEST_FILTER_RE.match(cleaned):
        raise ValueError(
            f"Unsupported characters in pytest -k filter {test_filter!r}. "
            "Allowed: letters, digits, spaces, and _ . - [ ] ( ) : /"
        )
    return cleaned


def validate_pytest_target(pytest_target: str) -> str:
    """Validate a relative pytest target path or nodeid inside the synced worktree."""
    cleaned = pytest_target.strip()
    if not cleaned:
        raise ValueError("Pytest target path must not be empty.")
    if cleaned.startswith("-"):
        raise ValueError(f"Pytest target path must not start with '-': {pytest_target!r}")
    if cleaned.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", cleaned):
        raise ValueError(f"Pytest target path must be repository-relative: {pytest_target!r}")
    if ".." in Path(cleaned.split("::", 1)[0]).parts or ".." in cleaned:
        raise ValueError(f"Pytest target path must not contain '..': {pytest_target!r}")
    if not _SAFE_PYTEST_TARGET_RE.match(cleaned):
        raise ValueError(f"Invalid characters in pytest target path: {pytest_target!r}")
    return cleaned.replace("\\", "/")


def redact_secret(text: str, secret: str | None) -> str:
    """Replace any occurrence of secret (raw, JSON-escaped, or URL-encoded) with <REDACTED>."""
    if not text or not secret:
        return text
    redacted = text.replace(secret, REDACTED_PLACEHOLDER)
    json_escaped = json.dumps(secret)[1:-1]
    if json_escaped and json_escaped != secret:
        redacted = redacted.replace(json_escaped, REDACTED_PLACEHOLDER)
    url_encoded = urllib.parse.quote(secret, safe="")
    if url_encoded and url_encoded != secret:
        redacted = redacted.replace(url_encoded, REDACTED_PLACEHOLDER)
    return redacted


def normalize_llm_proxy_url(raw_url: str) -> str:
    """Normalize and validate an HTTP(S) OpenAI-compatible LLM proxy base URL."""
    url = raw_url.strip()
    if not url:
        raise LlmProxyConfigError("LLM proxy URL is empty.")
    if any(ch in url for ch in ("\r", "\n", "\x00")):
        raise LlmProxyConfigError("LLM proxy URL contains illegal control characters.")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise LlmProxyConfigError(
            f"Invalid LLM proxy URL '{raw_url}': expected http(s)://<host>:<port>/api/llm-proxy/v1"
        )
    if parsed.username or parsed.password:
        raise LlmProxyConfigError(
            "LLM proxy URL must not embed credentials; pass the bearer token via --llm-proxy-token-env."
        )
    path = parsed.path.rstrip("/")
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))


def resolve_llm_proxy_config(
    cli_proxy_url: str | None = None,
    token_env: str = DEFAULT_LLM_PROXY_TOKEN_ENV,
    model: str = DEFAULT_LLM_MODEL,
    require_proxy: bool = False,
    env: Mapping[str, str] | None = None,
) -> LlmProxyConfig | None:
    """Resolve strictly opt-in LLM proxy settings without reading tokens in offline mode.

    Returns None when neither --llm-proxy-url nor UFO_LLM_PROXY_URL is set (and
    require_proxy is False), ensuring default offline runs never read secret
    environment variables or write guest proxy configs.
    """
    env_map = os.environ if env is None else env

    raw_url: str | None = None
    source: str | None = None
    if cli_proxy_url and cli_proxy_url.strip():
        raw_url = cli_proxy_url.strip()
        source = "--llm-proxy-url"
    else:
        env_url = env_map.get("UFO_LLM_PROXY_URL", "").strip()
        if env_url:
            raw_url = env_url
            source = "env:UFO_LLM_PROXY_URL"

    if not raw_url:
        if require_proxy:
            raise LlmProxyConfigError(
                "--llm-proxy-check requires --llm-proxy-url or UFO_LLM_PROXY_URL "
                "(e.g. http://172.23.96.1:5084/api/llm-proxy/v1)."
            )
        return None

    base_url = normalize_llm_proxy_url(raw_url)

    env_var_name = (token_env or "").strip()
    if not env_var_name or not _SAFE_ENV_VAR_RE.match(env_var_name):
        raise LlmProxyConfigError(
            f"Invalid --llm-proxy-token-env name {token_env!r}: "
            "expected a valid environment variable identifier (e.g. FACTORY_LLM_PROXY_TOKEN)."
        )

    token = env_map.get(env_var_name, "").strip()
    if not token:
        raise LlmProxyConfigError(
            f"LLM proxy token environment variable '{env_var_name}' is not set or empty. "
            f"Set {env_var_name} in the host environment instead of passing secrets on the CLI."
        )
    if any(ch in token for ch in ("\r", "\n", "\x00")):
        raise LlmProxyConfigError(
            f"LLM proxy token in environment variable '{env_var_name}' contains illegal control characters."
        )

    cleaned_model = (model or "").strip()
    if not cleaned_model or not _SAFE_LLM_MODEL_RE.match(cleaned_model):
        raise LlmProxyConfigError(
            f"Invalid --llm-model value {model!r}: use alphanumerics and . _ : / - only."
        )

    assert source is not None
    return LlmProxyConfig(
        base_url=base_url,
        models_url=f"{base_url}/models",
        token_env=env_var_name,
        token=token,
        model=cleaned_model,
        source=source,
    )


def _yaml_quote(value: str) -> str:
    """Safely encode a string as a YAML 1.2 double-quoted scalar using stdlib json."""
    return json.dumps(value, ensure_ascii=False)


def render_ufo_agents_yaml(proxy: LlmProxyConfig) -> str:
    """Render a temporary guest-only config/ufo/agents.yaml pointing at the LLM proxy."""
    api_base = _yaml_quote(proxy.base_url)
    api_key = _yaml_quote(proxy.token)
    api_model = _yaml_quote(proxy.model)
    return "\n".join(
        [
            "# Temporary guest-only UFO agent configuration generated by scripts/run-vm-tests.py.",
            "# Never commit or persist outside the isolated VM workspace.",
            "",
            "HOST_AGENT:",
            "  VISUAL_MODE: True",
            "  REASONING_MODEL: False",
            '  API_TYPE: "openai"',
            f"  API_BASE: {api_base}",
            f"  API_KEY: {api_key}",
            f"  API_MODEL: {api_model}",
            '  PROMPT: "ufo/prompts/share/base/host_agent.yaml"',
            '  EXAMPLE_PROMPT: "ufo/prompts/examples/{mode}/host_agent_example.yaml"',
            "",
            "APP_AGENT:",
            "  VISUAL_MODE: True",
            "  REASONING_MODEL: False",
            '  API_TYPE: "openai"',
            f"  API_BASE: {api_base}",
            f"  API_KEY: {api_key}",
            f"  API_MODEL: {api_model}",
            '  PROMPT: "ufo/prompts/share/base/app_agent.yaml"',
            '  EXAMPLE_PROMPT: "ufo/prompts/examples/{mode}/app_agent_example.yaml"',
            '  EXAMPLE_PROMPT_AS: "ufo/prompts/examples/{mode}/app_agent_example_as.yaml"',
            "",
            "BACKUP_AGENT:",
            "  VISUAL_MODE: True",
            '  API_TYPE: "openai"',
            f"  API_BASE: {api_base}",
            f"  API_KEY: {api_key}",
            f"  API_MODEL: {api_model}",
            "",
            "EVALUATION_AGENT:",
            "  VISUAL_MODE: True",
            "  REASONING_MODEL: False",
            '  API_TYPE: "openai"',
            f"  API_BASE: {api_base}",
            f"  API_KEY: {api_key}",
            f"  API_MODEL: {api_model}",
            "",
            "OPERATOR:",
            "  VISUAL_MODE: True",
            "  REASONING_MODEL: False",
            '  API_TYPE: "openai"',
            f"  API_BASE: {api_base}",
            f"  API_KEY: {api_key}",
            f"  API_MODEL: {api_model}",
            "",
        ]
    )


def render_galaxy_agent_yaml(proxy: LlmProxyConfig) -> str:
    """Render a temporary guest-only config/galaxy/agent.yaml pointing at the LLM proxy."""
    api_base = _yaml_quote(proxy.base_url)
    api_key = _yaml_quote(proxy.token)
    api_model = _yaml_quote(proxy.model)
    return "\n".join(
        [
            "# Temporary guest-only Galaxy Constellation agent configuration generated by scripts/run-vm-tests.py.",
            "# Never commit or persist outside the isolated VM workspace.",
            "",
            "CONSTELLATION_AGENT:",
            "  REASONING_MODEL: False",
            '  API_TYPE: "openai"',
            f"  API_BASE: {api_base}",
            f"  API_KEY: {api_key}",
            f"  API_MODEL: {api_model}",
            '  CONSTELLATION_CREATION_PROMPT: "galaxy/prompts/constellation/share/constellation_creation.yaml"',
            '  CONSTELLATION_EDITING_PROMPT: "galaxy/prompts/constellation/share/constellation_editing.yaml"',
            '  CONSTELLATION_CREATION_EXAMPLE_PROMPT: "galaxy/prompts/constellation/examples/constellation_creation_example.yaml"',
            '  CONSTELLATION_EDITING_EXAMPLE_PROMPT: "galaxy/prompts/constellation/examples/constellation_editing_example.yaml"',
            "",
        ]
    )


def resolve_suite_plan(
    suite: str | None = None,
    paths: Sequence[str] | None = None,
    llm_proxy_check: bool = False,
) -> list[SuiteInvocation]:
    """Resolve CLI --suite / --paths options into isolated pytest invocations."""
    if suite is not None and paths:
        raise ValueError("Specify either --suite or --paths, not both.")

    if paths:
        validated = tuple(validate_pytest_target(p) for p in paths)
        return [SuiteInvocation(name="paths", targets=validated)]

    if suite is None and llm_proxy_check:
        # Standalone --llm-proxy-check runs reachability + guest config verification only.
        return []

    selected = suite or "all"
    if selected == "all":
        return [SuiteInvocation(name=name, targets=SUITES[name]) for name in SUITE_ORDER]
    if selected in SUITES:
        return [SuiteInvocation(name=selected, targets=SUITES[selected])]

    valid = ", ".join((*SUITE_ORDER, "all"))
    raise ValueError(f"Unknown test suite {selected!r}. Choose one of: {valid}")


def build_remote_pytest_command(
    run_dir: str,
    targets: Sequence[str],
    vm_python: str,
    test_filter: str | None = None,
) -> str:
    """Build one isolated Windows cmd.exe pytest command for uxer_manage(exec)."""
    if not targets:
        raise ValueError("At least one pytest target is required.")
    validated_targets = [validate_pytest_target(t) for t in targets]
    targets_arg = " ".join(validated_targets)
    cmd = (
        f'cd /d "{run_dir}" && '
        f'set "PYTHONPATH={run_dir}" && '
        f'set "PYTHONDONTWRITEBYTECODE=1" && '
        f'set "GALAXY_WEBUI_API_KEY=" && '
        f'set "UFO_MCP_API_KEY=" && '
        f'"{vm_python}" -m pytest -p no:cacheprovider -q {targets_arg}'
    )
    if test_filter is not None and test_filter.strip():
        safe_filter = validate_test_filter(test_filter)
        cmd = f'{cmd} -k "{safe_filter}"'
    return cmd


def _build_remote_python_exec_command(python_exe: str, py_code: str) -> str:
    """Wrap a short Python snippet for cmd.exe /c without quote-stripping hazards."""
    encoded = base64.b64encode(py_code.encode("utf-8")).decode("ascii")
    # Leading 'call ' prevents cmd.exe /c from stripping outer quotes.
    return (
        f'call "{python_exe}" -c '
        f'"import base64; exec(base64.b64decode(\'{encoded}\').decode(\'utf-8\'))"'
    )


def _manage_args(base_args: dict[str, Any], api_key: str | None) -> dict[str, Any]:
    if api_key:
        return {**base_args, "api_key": api_key}
    return base_args


def _extract_pytest_summary(stdout: str, stderr: str) -> str:
    for text in (stdout, stderr):
        if not text:
            continue
        match = _PYTEST_SUMMARY_RE.search(text.strip())
        if match:
            return match.group(1).strip()
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if lines:
            return lines[-1]
    return "(no output)"


def upload_zip_to_vm(
    client: McpSseClient,
    remote_zip_path: str,
    zip_bytes: bytes,
    chunk_bytes: int = DEFAULT_UPLOAD_CHUNK_BYTES,
    timeout: float = 60.0,
) -> None:
    """Upload zip bytes to the VM via chunked uxer_file(action='write') calls."""
    if chunk_bytes <= 0:
        raise ValueError("chunk_bytes must be positive")
    total = len(zip_bytes)
    offset = 0
    while offset < total:
        chunk = zip_bytes[offset : offset + chunk_bytes]
        b64_chunk = base64.b64encode(chunk).decode("ascii")
        res = client.call_tool(
            "uxer_file",
            {
                "action": "write",
                "path": remote_zip_path,
                "data_base64": b64_chunk,
                "append": offset > 0,
            },
            timeout=timeout,
        )
        payload = extract_tool_json(res, "uxer_file")
        if payload.get("status") != "ok":
            raise McpProtocolError(
                f"Failed to write chunk at offset {offset} to {remote_zip_path}: {payload!r}"
            )
        offset += len(chunk)


def ensure_remote_venv(
    client: McpSseClient,
    venv_dir: str = DEFAULT_REMOTE_VENV,
    bootstrap_python: str = DEFAULT_VM_BOOTSTRAP_PYTHON,
    requirements: Sequence[str] = UFO_VM_TEST_REQUIREMENTS,
    pip_index_url: str | None = None,
    pip_extra_index_url: str | None = None,
    recreate: bool = False,
    api_key: str | None = None,
    timeout: float = 300.0,
) -> dict[str, Any]:
    """Create or reuse the isolated UFO Python virtualenv inside the VM."""
    deps_hash = compute_venv_deps_hash(requirements)
    pip_extra_args: list[str] = []
    if pip_index_url and pip_index_url.strip():
        pip_extra_args.extend(["--index-url", pip_index_url.strip()])
    if pip_extra_index_url and pip_extra_index_url.strip():
        pip_extra_args.extend(["--extra-index-url", pip_extra_index_url.strip()])

    py_script = (
        "import json, os, shutil, subprocess, sys\n"
        f"venv_dir = {venv_dir!r}\n"
        f"expected_hash = {deps_hash!r}\n"
        f"reqs = {list(requirements)!r}\n"
        f"smoke_mods = {list(VENV_SMOKE_IMPORTS)!r}\n"
        f"pip_extra = {pip_extra_args!r}\n"
        f"recreate = {bool(recreate)!r}\n"
        f"stamp_path = os.path.join(venv_dir, {VENV_DEPS_STAMP_FILE!r})\n"
        "venv_py = os.path.join(venv_dir, 'Scripts', 'python.exe')\n"
        "smoke_code = 'import ' + ', '.join(smoke_mods)\n"
        "def smoke_ok():\n"
        "    if not os.path.isfile(venv_py):\n"
        "        return False\n"
        "    r = subprocess.run([venv_py, '-c', smoke_code], capture_output=True, text=True)\n"
        "    return r.returncode == 0\n"
        "current_hash = ''\n"
        "if os.path.isfile(stamp_path):\n"
        "    with open(stamp_path, 'r', encoding='utf-8') as f:\n"
        "        current_hash = f.read().strip()\n"
        "if (not recreate) and current_hash == expected_hash and smoke_ok():\n"
        "    print(json.dumps({'venv_status': 'reused', 'python': venv_py, 'hash': expected_hash}))\n"
        "    raise SystemExit(0)\n"
        "base_py = os.path.join(sys.base_prefix, 'python.exe')\n"
        "if not os.path.isfile(base_py):\n"
        "    base_py = sys.executable\n"
        "if recreate and os.path.isdir(venv_dir):\n"
        "    shutil.rmtree(venv_dir, ignore_errors=True)\n"
        "if not os.path.isfile(venv_py):\n"
        "    os.makedirs(os.path.dirname(venv_dir) or '.', exist_ok=True)\n"
        "    r = subprocess.run([base_py, '-m', 'venv', venv_dir], capture_output=True, text=True)\n"
        "    if r.returncode != 0:\n"
        "        sys.stderr.write(r.stdout + '\\n' + r.stderr)\n"
        "        raise SystemExit(r.returncode)\n"
        "pip_cmd = [venv_py, '-m', 'pip', 'install', '--disable-pip-version-check', '--no-input'] + pip_extra + reqs\n"
        "r = subprocess.run(pip_cmd, capture_output=True, text=True)\n"
        "if r.returncode != 0:\n"
        "    sys.stderr.write(r.stdout[-4000:] + '\\n' + r.stderr[-4000:])\n"
        "    raise SystemExit(r.returncode)\n"
        "sr = subprocess.run([venv_py, '-c', smoke_code], capture_output=True, text=True)\n"
        "if sr.returncode != 0:\n"
        "    sys.stderr.write('Smoke import check failed:\\n' + sr.stderr)\n"
        "    raise SystemExit(sr.returncode)\n"
        "with open(stamp_path, 'w', encoding='utf-8') as f:\n"
        "    f.write(expected_hash + '\\n')\n"
        "print(json.dumps({'venv_status': 'installed', 'python': venv_py, 'hash': expected_hash}))\n"
    )

    cmd = _build_remote_python_exec_command(bootstrap_python, py_script)
    res = client.call_tool(
        "uxer_manage",
        _manage_args({"action": "exec", "command": cmd, "timeout": int(timeout)}, api_key),
        timeout=timeout + 30.0,
    )
    payload = extract_tool_json(res, "uxer_manage")
    if payload.get("status") != "ok" or payload.get("exit_code") != 0:
        stderr_preview = (payload.get("stderr") or payload.get("stdout") or "")[-1500:]
        raise VenvSetupError(
            f"Failed to prepare isolated UFO venv at {venv_dir} inside VM "
            f"(exit_code={payload.get('exit_code')}): {stderr_preview}\n"
            "If PyPI access is blocked in the VM, configure an internal PyPI mirror via "
            "--pip-index-url / UFO_VM_PIP_INDEX_URL or VM pip.ini."
        )

    stdout = (payload.get("stdout") or "").strip()
    for line in reversed(stdout.splitlines()):
        try:
            parsed = json.loads(line.strip())
            if isinstance(parsed, dict) and "venv_status" in parsed:
                return parsed
        except json.JSONDecodeError:
            continue
    return {"venv_status": "ready", "python": rf"{venv_dir}\Scripts\python.exe", "hash": deps_hash}


def extract_zip_on_vm(
    client: McpSseClient,
    remote_zip_path: str,
    run_dir: str,
    python_exe: str = DEFAULT_VM_BOOTSTRAP_PYTHON,
    api_key: str | None = None,
    timeout: float = 60.0,
) -> None:
    """Extract the uploaded worktree zip into a clean isolated directory on the VM."""
    py_script = (
        "import os, shutil, zipfile\n"
        f"d = {run_dir!r}\n"
        f"z = {remote_zip_path!r}\n"
        "shutil.rmtree(d, ignore_errors=True)\n"
        "os.makedirs(d, exist_ok=True)\n"
        "with zipfile.ZipFile(z, 'r') as zf:\n"
        "    zf.extractall(d)\n"
        "print('UFO_EXTRACT_OK')\n"
    )
    cmd = _build_remote_python_exec_command(python_exe, py_script)
    res = client.call_tool(
        "uxer_manage",
        _manage_args({"action": "exec", "command": cmd, "timeout": int(timeout)}, api_key),
        timeout=timeout + 15.0,
    )
    payload = extract_tool_json(res, "uxer_manage")
    if payload.get("status") != "ok" or payload.get("exit_code") != 0:
        raise RemoteTestFailure(
            f"Failed to extract candidate UFO worktree on VM: {payload!r}"
        )


def write_guest_proxy_configs(
    client: McpSseClient,
    run_dir: str,
    proxy: LlmProxyConfig,
    timeout: float = 30.0,
) -> list[str]:
    """Write temporary guest-only UFO and Galaxy agent configs inside the VM workspace.

    Writes exclusively via uxer_file(action='write') inside run_dir so credentials
    never touch the host worktree and never appear on a Windows command line.
    """
    files = [
        (
            f"{run_dir}\\{GUEST_UFO_AGENTS_CONFIG_REL.replace('/', '\\')}",
            render_ufo_agents_yaml(proxy),
        ),
        (
            f"{run_dir}\\{GUEST_GALAXY_AGENT_CONFIG_REL.replace('/', '\\')}",
            render_galaxy_agent_yaml(proxy),
        ),
    ]
    written_paths: list[str] = []
    for remote_path, content in files:
        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        try:
            res = client.call_tool(
                "uxer_file",
                {
                    "action": "write",
                    "path": remote_path,
                    "data_base64": encoded,
                    "append": False,
                },
                timeout=timeout,
            )
            payload = extract_tool_json(res, "uxer_file")
        except Exception as exc:
            raise LlmProxyCheckError(
                redact_secret(
                    f"Failed to write temporary guest proxy config '{remote_path}': {exc}",
                    proxy.token,
                )
            ) from exc
        if payload.get("status") != "ok":
            raise LlmProxyCheckError(
                redact_secret(
                    f"Failed to write temporary guest proxy config '{remote_path}': {payload!r}",
                    proxy.token,
                )
            )
        written_paths.append(remote_path)
    return written_paths


def verify_remote_llm_proxy(
    client: McpSseClient,
    run_dir: str,
    proxy: LlmProxyConfig,
    python_exe: str,
    api_key: str | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    """Verify inside the VM that guest proxy configs parse cleanly and <proxy>/models responds 200."""
    ufo_cfg_path = f"{run_dir}\\{GUEST_UFO_AGENTS_CONFIG_REL.replace('/', '\\')}"
    galaxy_cfg_path = f"{run_dir}\\{GUEST_GALAXY_AGENT_CONFIG_REL.replace('/', '\\')}"

    # Read API_KEY from the guest-only YAML file inside the VM instead of passing
    # the bearer token through cmd.exe arguments.
    py_script = (
        "import json, os, re, sys, urllib.error, urllib.request\n"
        f"ufo_cfg_path = {ufo_cfg_path!r}\n"
        f"galaxy_cfg_path = {galaxy_cfg_path!r}\n"
        f"expected_base = {proxy.base_url!r}\n"
        f"expected_model = {proxy.model!r}\n"
        f"models_url = {proxy.models_url!r}\n"
        f"req_timeout = {float(timeout)!r}\n"
        "def load_cfg(path):\n"
        "    if not os.path.isfile(path):\n"
        "        raise RuntimeError(f'Missing temporary guest config: {path}')\n"
        "    raw = open(path, 'r', encoding='utf-8').read()\n"
        "    try:\n"
        "        import yaml\n"
        "        data = yaml.safe_load(raw)\n"
        "        if not isinstance(data, dict):\n"
        "            raise RuntimeError(f'Invalid YAML mapping in {path}')\n"
        "        return data\n"
        "    except ModuleNotFoundError:\n"
        "        # Fallback parser when PyYAML is not in the helper interpreter.\n"
        "        sections = {}\n"
        "        cur = None\n"
        "        for line in raw.splitlines():\n"
        "            if not line.strip() or line.lstrip().startswith('#'):\n"
        "                continue\n"
        "            if not line.startswith(' ') and line.endswith(':'):\n"
        "                cur = line[:-1].strip()\n"
        "                sections[cur] = {}\n"
        "            elif cur is not None and ':' in line:\n"
        "                k, _, v = line.strip().partition(':')\n"
        "                v = v.strip()\n"
        "                if v.startswith('\"') and v.endswith('\"'):\n"
        "                    v = json.loads(v)\n"
        "                sections[cur][k.strip()] = v\n"
        "        return sections\n"
        "ufo_cfg = load_cfg(ufo_cfg_path)\n"
        "galaxy_cfg = load_cfg(galaxy_cfg_path)\n"
        "for sec in ('HOST_AGENT', 'APP_AGENT', 'BACKUP_AGENT', 'EVALUATION_AGENT'):\n"
        "    entry = ufo_cfg.get(sec) or {}\n"
        "    if entry.get('API_TYPE') != 'openai' or entry.get('API_BASE') != expected_base or entry.get('API_MODEL') != expected_model or not entry.get('API_KEY'):\n"
        "        raise RuntimeError(f'Guest UFO config validation failed for {sec}')\n"
        "g_entry = galaxy_cfg.get('CONSTELLATION_AGENT') or {}\n"
        "if g_entry.get('API_TYPE') != 'openai' or g_entry.get('API_BASE') != expected_base or g_entry.get('API_MODEL') != expected_model or not g_entry.get('API_KEY'):\n"
        "    raise RuntimeError('Guest Galaxy config validation failed for CONSTELLATION_AGENT')\n"
        "token = str(ufo_cfg['HOST_AGENT']['API_KEY'])\n"
        "req = urllib.request.Request(\n"
        "    models_url,\n"
        "    headers={'Authorization': f'Bearer {token}', 'Accept': 'application/json'},\n"
        "    method='GET',\n"
        ")\n"
        "try:\n"
        "    with urllib.request.urlopen(req, timeout=req_timeout) as resp:\n"
        "        status = getattr(resp, 'status', 200)\n"
        "        body = resp.read().decode('utf-8', errors='replace')\n"
        "except urllib.error.HTTPError as exc:\n"
        "    err_body = exc.read().decode('utf-8', errors='replace')[:300]\n"
        "    err_body = err_body.replace(token, '<REDACTED>')\n"
        "    sys.stderr.write(f'HTTP {exc.code} from {models_url}: {err_body}\\n')\n"
        "    raise SystemExit(1)\n"
        "except Exception as exc:\n"
        "    msg = str(exc).replace(token, '<REDACTED>')\n"
        "    sys.stderr.write(f'Failed to reach {models_url}: {msg}\\n')\n"
        "    raise SystemExit(1)\n"
        "if status != 200:\n"
        "    sys.stderr.write(f'Unexpected HTTP {status} from {models_url}\\n')\n"
        "    raise SystemExit(1)\n"
        "try:\n"
        "    parsed = json.loads(body)\n"
        "except json.JSONDecodeError as exc:\n"
        "    sys.stderr.write(f'Invalid JSON from {models_url}: {exc}\\n')\n"
        "    raise SystemExit(1)\n"
        "if not isinstance(parsed, dict):\n"
        "    sys.stderr.write(f'Expected JSON object from {models_url}\\n')\n"
        "    raise SystemExit(1)\n"
        "models_data = parsed.get('data') if isinstance(parsed.get('data'), list) else []\n"
        "model_ids = [m.get('id') for m in models_data if isinstance(m, dict) and isinstance(m.get('id'), str)]\n"
        "print(json.dumps({\n"
        "    'status': 'ok',\n"
        "    'http_status': status,\n"
        "    'models_url': models_url,\n"
        "    'model': expected_model,\n"
        "    'model_count': len(model_ids),\n"
        "    'configured_model_available': (expected_model in model_ids) if model_ids else None,\n"
        "}))\n"
    )
    cmd = _build_remote_python_exec_command(python_exe, py_script)
    res = client.call_tool(
        "uxer_manage",
        _manage_args({"action": "exec", "command": cmd, "timeout": int(timeout) + 10}, api_key),
        timeout=timeout + 25.0,
    )
    payload = extract_tool_json(res, "uxer_manage")
    if payload.get("status") != "ok" or payload.get("exit_code") != 0:
        detail = redact_secret(
            (payload.get("stderr") or payload.get("stdout") or str(payload))[-1000:],
            proxy.token,
        )
        raise LlmProxyCheckError(
            f"In-VM LLM proxy check failed for {proxy.models_url} "
            f"(exit_code={payload.get('exit_code')}): {detail}"
        )

    stdout = redact_secret((payload.get("stdout") or "").strip(), proxy.token)
    for line in reversed(stdout.splitlines()):
        try:
            parsed = json.loads(line.strip())
            if isinstance(parsed, dict) and parsed.get("status") == "ok":
                return parsed
        except json.JSONDecodeError:
            continue
    raise LlmProxyCheckError(
        f"In-VM LLM proxy check for {proxy.models_url} did not return a valid JSON summary: {stdout[:300]!r}"
    )


def cleanup_guest_proxy_configs(
    client: McpSseClient,
    config_paths: Sequence[str],
    python_exe: str = DEFAULT_VM_BOOTSTRAP_PYTHON,
    api_key: str | None = None,
    timeout: float = 30.0,
) -> None:
    """Best-effort removal of temporary guest-only proxy config files inside the VM."""
    if not config_paths:
        return
    py_script = (
        "import os\n"
        f"for p in {list(config_paths)!r}:\n"
        "    try:\n"
        "        if os.path.exists(p):\n"
        "            os.remove(p)\n"
        "    except OSError:\n"
        "        pass\n"
    )
    cmd = _build_remote_python_exec_command(python_exe, py_script)
    try:
        client.call_tool(
            "uxer_manage",
            _manage_args({"action": "exec", "command": cmd, "timeout": int(timeout)}, api_key),
            timeout=timeout + 10.0,
        )
    except Exception:
        pass


def cleanup_remote_paths(
    client: McpSseClient,
    run_dir: str,
    remote_zip_path: str,
    python_exe: str = DEFAULT_VM_BOOTSTRAP_PYTHON,
    api_key: str | None = None,
    timeout: float = 30.0,
) -> None:
    """Best-effort cleanup of the isolated remote test directory and uploaded zip."""
    py_script = (
        "import os, shutil\n"
        f"shutil.rmtree({run_dir!r}, ignore_errors=True)\n"
        f"p = {remote_zip_path!r}\n"
        "if os.path.exists(p):\n"
        "    os.remove(p)\n"
    )
    cmd = _build_remote_python_exec_command(python_exe, py_script)
    try:
        client.call_tool(
            "uxer_manage",
            _manage_args({"action": "exec", "command": cmd, "timeout": int(timeout)}, api_key),
            timeout=timeout + 10.0,
        )
    except Exception:
        pass


def run_vm_test_suites(
    endpoint: EndpointResolution,
    repo_root: Path,
    suite_plan: Sequence[SuiteInvocation],
    vm_work_root: str = DEFAULT_REMOTE_WORK_ROOT,
    vm_venv: str = DEFAULT_REMOTE_VENV,
    vm_python: str | None = None,
    vm_bootstrap_python: str = DEFAULT_VM_BOOTSTRAP_PYTHON,
    test_filter: str | None = None,
    pip_index_url: str | None = None,
    pip_extra_index_url: str | None = None,
    connect_timeout: float = 15.0,
    venv_timeout: float = 300.0,
    pytest_timeout: float = 240.0,
    skip_venv_setup: bool = False,
    recreate_venv: bool = False,
    keep_remote: bool = False,
    dry_run: bool = False,
    llm_proxy: LlmProxyConfig | None = None,
    llm_proxy_check: bool = False,
) -> dict[str, Any]:
    """Run health check, archive sync, VM venv setup, optional LLM proxy setup/check, and isolated pytest suites."""
    started = time.monotonic()
    effective_vm_python = vm_python or rf"{vm_venv}\Scripts\python.exe"
    proxy_token = llm_proxy.token if llm_proxy is not None else None

    if llm_proxy_check and llm_proxy is None:
        raise LlmProxyConfigError(
            "--llm-proxy-check requires --llm-proxy-url or UFO_LLM_PROXY_URL."
        )

    run_id = f"run-{uuid.uuid4().hex[:12]}"
    run_dir = f"{vm_work_root}\\{run_id}"
    remote_zip_path = f"{vm_work_root}\\{run_id}.zip"

    planned_commands = [
        {
            "suite": inv.name,
            "targets": list(inv.targets),
            "command": build_remote_pytest_command(
                run_dir=run_dir,
                targets=inv.targets,
                vm_python=effective_vm_python,
                test_filter=test_filter,
            ),
        }
        for inv in suite_plan
    ]

    zip_bytes, archive_summary = package_worktree(repo_root)

    print(
        f"[ufo-vm-tests] Target VM '{endpoint.vm_name}' -> {endpoint.sse_url} "
        f"(source: {endpoint.source})",
        flush=True,
    )
    print(
        f"[ufo-vm-tests] Archive ready: {archive_summary.file_count} files "
        f"({archive_summary.zip_bytes_len / 1024:.1f} KiB, "
        f"{archive_summary.excluded_count} excluded entries)",
        flush=True,
    )
    if llm_proxy is not None:
        print(
            f"[ufo-vm-tests] Opt-in LLM proxy enabled: base_url={llm_proxy.base_url} "
            f"model={llm_proxy.model} token_env={llm_proxy.token_env} (redacted) "
            f"source={llm_proxy.source}",
            flush=True,
        )

    if dry_run:
        print(
            f"[ufo-vm-tests] DRY-RUN: remote workspace={run_dir}, "
            f"vm_venv={vm_venv} (skip_setup={skip_venv_setup}), "
            f"vm_python={effective_vm_python}",
            flush=True,
        )
        guest_proxy_plan: dict[str, Any] | None = None
        if llm_proxy is not None:
            guest_configs = [
                f"{run_dir}\\{GUEST_UFO_AGENTS_CONFIG_REL.replace('/', '\\')}",
                f"{run_dir}\\{GUEST_GALAXY_AGENT_CONFIG_REL.replace('/', '\\')}",
            ]
            guest_proxy_plan = {
                "base_url": llm_proxy.base_url,
                "models_url": llm_proxy.models_url,
                "model": llm_proxy.model,
                "token_env": llm_proxy.token_env,
                "check_models": llm_proxy_check,
                "guest_config_paths": guest_configs,
            }
            print(
                f"[ufo-vm-tests] DRY-RUN guest proxy configs (temporary, cleaned on exit): "
                f"{', '.join(guest_configs)}",
                flush=True,
            )
            if llm_proxy_check:
                print(
                    f"[ufo-vm-tests] DRY-RUN LLM proxy check: GET {llm_proxy.models_url} "
                    f"(Bearer from {llm_proxy.token_env}, redacted)",
                    flush=True,
                )
        for item in planned_commands:
            print(
                f"[ufo-vm-tests] DRY-RUN suite '{item['suite']}': {item['command']}",
                flush=True,
            )
        return {
            "status": "dry-run",
            "vm": endpoint.vm_name,
            "url": endpoint.sse_url,
            "source": endpoint.source,
            "archive": {
                "file_count": archive_summary.file_count,
                "excluded_count": archive_summary.excluded_count,
                "zip_bytes": archive_summary.zip_bytes_len,
            },
            "venv": {"path": vm_venv, "python": effective_vm_python, "skip_setup": skip_venv_setup},
            "llm_proxy": guest_proxy_plan,
            "planned_commands": planned_commands,
        }

    health = check_health(
        endpoint.health_url,
        timeout=connect_timeout,
        api_key=endpoint.api_key,
    )
    print(
        f"[ufo-vm-tests] Health OK: server={health.get('server')} version={health.get('version')}",
        flush=True,
    )

    sse_read_timeout = max(venv_timeout, pytest_timeout) + 90.0
    suite_results: list[dict[str, Any]] = []
    proxy_check_result: dict[str, Any] | None = None
    planned_guest_proxy_paths = (
        [
            f"{run_dir}\\{GUEST_UFO_AGENTS_CONFIG_REL.replace('/', '\\')}",
            f"{run_dir}\\{GUEST_GALAXY_AGENT_CONFIG_REL.replace('/', '\\')}",
        ]
        if llm_proxy is not None
        else []
    )
    proxy_configs_attempted = False

    with McpSseClient(
        endpoint.sse_url,
        connect_timeout=connect_timeout,
        sse_read_timeout=sse_read_timeout,
        api_key=endpoint.api_key,
    ) as client:
        try:
            venv_info: dict[str, Any] = {
                "venv_status": "skipped",
                "python": effective_vm_python,
            }
            if not skip_venv_setup and planned_commands:
                print(
                    f"[ufo-vm-tests] Ensuring isolated VM venv at {vm_venv}...",
                    flush=True,
                )
                venv_info = ensure_remote_venv(
                    client,
                    venv_dir=vm_venv,
                    bootstrap_python=vm_bootstrap_python,
                    pip_index_url=pip_index_url,
                    pip_extra_index_url=pip_extra_index_url,
                    recreate=recreate_venv,
                    api_key=endpoint.api_key,
                    timeout=venv_timeout,
                )
                print(
                    f"[ufo-vm-tests] VM venv {venv_info.get('venv_status')}: "
                    f"{venv_info.get('python')}",
                    flush=True,
                )

            helper_python = (
                effective_vm_python
                if (skip_venv_setup and planned_commands)
                else vm_bootstrap_python
            )

            print(
                f"[ufo-vm-tests] Uploading candidate archive to {remote_zip_path}...",
                flush=True,
            )
            upload_zip_to_vm(
                client,
                remote_zip_path,
                zip_bytes,
                timeout=max(60.0, connect_timeout),
            )

            print(
                f"[ufo-vm-tests] Extracting isolated UFO workspace at {run_dir}...",
                flush=True,
            )
            extract_zip_on_vm(
                client,
                remote_zip_path,
                run_dir,
                python_exe=helper_python,
                api_key=endpoint.api_key,
                timeout=60.0,
            )

            if llm_proxy is not None:
                print(
                    f"[ufo-vm-tests] Writing temporary guest-only agent configs inside {run_dir}...",
                    flush=True,
                )
                proxy_configs_attempted = True
                write_guest_proxy_configs(
                    client,
                    run_dir=run_dir,
                    proxy=llm_proxy,
                    timeout=max(30.0, connect_timeout),
                )

                if llm_proxy_check:
                    print(
                        f"[ufo-vm-tests] Verifying in-VM reachability of {llm_proxy.models_url}...",
                        flush=True,
                    )
                    proxy_check_python = (
                        effective_vm_python if planned_commands else helper_python
                    )
                    proxy_check_result = verify_remote_llm_proxy(
                        client,
                        run_dir=run_dir,
                        proxy=llm_proxy,
                        python_exe=proxy_check_python,
                        api_key=endpoint.api_key,
                        timeout=max(15.0, connect_timeout),
                    )
                    print(
                        f"[ufo-vm-tests] LLM proxy check OK: http={proxy_check_result.get('http_status')} "
                        f"models={proxy_check_result.get('model_count')} "
                        f"configured_model_available={proxy_check_result.get('configured_model_available')}",
                        flush=True,
                    )

            failed_suites: list[str] = []
            for item in planned_commands:
                suite_name = item["suite"]
                pytest_cmd = item["command"]
                suite_started = time.monotonic()
                print(
                    f"[ufo-vm-tests] Running suite '{suite_name}' in isolated pytest process...",
                    flush=True,
                )
                exec_res = client.call_tool(
                    "uxer_manage",
                    _manage_args(
                        {
                            "action": "exec",
                            "command": pytest_cmd,
                            "timeout": int(pytest_timeout),
                        },
                        endpoint.api_key,
                    ),
                    timeout=pytest_timeout + 30.0,
                )
                exec_payload = extract_tool_json(exec_res, "uxer_manage")
                stdout = redact_secret(exec_payload.get("stdout") or "", proxy_token)
                stderr = redact_secret(exec_payload.get("stderr") or "", proxy_token)
                if stdout:
                    print(stdout, flush=True)
                if stderr:
                    print(stderr, file=sys.stderr, flush=True)

                status_ok = exec_payload.get("status") == "ok"
                exit_code = exec_payload.get("exit_code")
                suite_elapsed = round(time.monotonic() - suite_started, 2)
                summary_line = _extract_pytest_summary(stdout, stderr)
                passed = status_ok and exit_code == 0

                suite_results.append(
                    {
                        "suite": suite_name,
                        "targets": item["targets"],
                        "exit_code": exit_code,
                        "passed": passed,
                        "elapsed_seconds": suite_elapsed,
                        "summary": summary_line,
                    }
                )
                badge = "PASS" if passed else "FAIL"
                print(
                    f"[ufo-vm-tests] Suite '{suite_name}': {badge} "
                    f"(exit={exit_code}, {suite_elapsed:.1f}s) -- {summary_line}",
                    flush=True,
                )
                if not passed:
                    failed_suites.append(f"{suite_name} (exit={exit_code})")

            elapsed = round(time.monotonic() - started, 2)
            if failed_suites:
                raise RemoteTestFailure(
                    f"UFO VM test suite(s) failed on '{endpoint.vm_name}': "
                    + ", ".join(failed_suites)
                )

            if suite_results:
                print(
                    f"[ufo-vm-tests] ALL {len(suite_results)} SUITE(S) PASSED ({elapsed:.1f}s)",
                    flush=True,
                )
            else:
                print(
                    f"[ufo-vm-tests] LLM PROXY CHECK PASSED ({elapsed:.1f}s)",
                    flush=True,
                )
            return {
                "status": "ok",
                "vm": endpoint.vm_name,
                "url": endpoint.sse_url,
                "source": endpoint.source,
                "elapsed_seconds": elapsed,
                "venv": venv_info,
                "llm_proxy_check": proxy_check_result,
                "suites": suite_results,
            }
        finally:
            cleanup_python = (
                effective_vm_python
                if (skip_venv_setup and planned_commands)
                else vm_bootstrap_python
            )
            # Always delete temporary guest-only proxy configs (even with --keep-remote
            # or after a partial write failure) so bearer tokens never persist in the VM.
            if proxy_configs_attempted and planned_guest_proxy_paths:
                cleanup_guest_proxy_configs(
                    client,
                    planned_guest_proxy_paths,
                    python_exe=cleanup_python,
                    api_key=endpoint.api_key,
                )
            if not keep_remote:
                cleanup_remote_paths(
                    client,
                    run_dir,
                    remote_zip_path,
                    python_exe=cleanup_python,
                    api_key=endpoint.api_key,
                )


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for UFO's run-vm-tests.py."""
    parser = argparse.ArgumentParser(
        description=(
            "Run UFO offline pytest suites inside an isolated Hyper-V VM "
            "(default: inTest) over the Uxer MCP SSE server."
        )
    )
    parser.add_argument(
        "--vm",
        default=None,
        help=f"Target VM name (default: UXER_VM_NAME env var or '{DEFAULT_VM_NAME}').",
    )
    parser.add_argument(
        "--url",
        default=None,
        help="Explicit Uxer SSE endpoint URL (highest priority, e.g. http://172.23.102.15:8769/sse).",
    )
    parser.add_argument(
        "--suite",
        choices=(*SUITE_ORDER, "all"),
        default=None,
        help=(
            "Named offline suite to run in isolation (default: 'all' when --paths is omitted). "
            "'all' executes each suite in its own separate pytest process."
        ),
    )
    parser.add_argument(
        "--paths",
        nargs="+",
        default=None,
        help="Explicit repository-relative pytest test file(s) or nodeid(s) to run inside the VM.",
    )
    parser.add_argument(
        "-k",
        "--filter",
        dest="test_filter",
        default=None,
        help="Optional pytest -k expression forwarded to remote pytest invocations.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Resolve endpoint, validate archive/suites, and print planned VM commands without connecting.",
    )
    parser.add_argument(
        "--skip-venv-setup",
        action="store_true",
        help=rf"Reuse existing VM venv without checking or installing packages ({DEFAULT_REMOTE_VENV}).",
    )
    parser.add_argument(
        "--recreate-venv",
        action="store_true",
        help=rf"Force recreating the isolated VM venv at {DEFAULT_REMOTE_VENV} from scratch.",
    )
    parser.add_argument(
        "--keep-remote",
        action="store_true",
        help="Keep the extracted remote workspace and zip on the VM for debugging.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to candidate UFO worktree (default: repository root).",
    )
    parser.add_argument(
        "--vm-root",
        type=Path,
        default=DEFAULT_VM_ROOT,
        help=rf"Host directory containing per-VM endpoint.json files (default: {DEFAULT_VM_ROOT}).",
    )
    parser.add_argument(
        "--vm-work-root",
        default=DEFAULT_REMOTE_WORK_ROOT,
        help=rf"Guest root directory for isolated UFO test runs (default: {DEFAULT_REMOTE_WORK_ROOT}).",
    )
    parser.add_argument(
        "--vm-venv",
        default=DEFAULT_REMOTE_VENV,
        help=rf"Guest virtualenv directory for UFO test dependencies (default: {DEFAULT_REMOTE_VENV}).",
    )
    parser.add_argument(
        "--vm-python",
        default=None,
        help=r"Optional explicit guest Python executable override (default: <vm-venv>\Scripts\python.exe).",
    )
    parser.add_argument(
        "--vm-bootstrap-python",
        default=DEFAULT_VM_BOOTSTRAP_PYTHON,
        help=rf"Guest Python executable used to bootstrap <vm-venv> and extract zips (default: {DEFAULT_VM_BOOTSTRAP_PYTHON}).",
    )
    parser.add_argument(
        "--pip-index-url",
        default=None,
        help="Optional pip --index-url inside the VM (defaults to UFO_VM_PIP_INDEX_URL if set).",
    )
    parser.add_argument(
        "--pip-extra-index-url",
        default=None,
        help="Optional pip --extra-index-url inside the VM (defaults to UFO_VM_PIP_EXTRA_INDEX_URL if set).",
    )
    parser.add_argument(
        "--connect-timeout",
        type=float,
        default=15.0,
        help="Timeout in seconds for HTTP /health and SSE handshake (default: 15).",
    )
    parser.add_argument(
        "--venv-timeout",
        type=float,
        default=300.0,
        help="Timeout in seconds for VM venv creation / pip install (default: 300).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=240.0,
        help="Timeout in seconds per remote pytest suite invocation (default: 240).",
    )
    parser.add_argument(
        "--llm-proxy-url",
        default=None,
        help=(
            "Opt-in host-side OpenAI-compatible CloudGPT proxy base URL reachable from inTest "
            "(or set UFO_LLM_PROXY_URL, e.g. http://172.23.96.1:5084/api/llm-proxy/v1). "
            "Omitted by default so Stage 6 runs remain strictly offline and zero-secret."
        ),
    )
    parser.add_argument(
        "--llm-proxy-token-env",
        default=DEFAULT_LLM_PROXY_TOKEN_ENV,
        help=(
            "Host environment variable holding the bearer token for --llm-proxy-url "
            f"(default: {DEFAULT_LLM_PROXY_TOKEN_ENV}). Never pass raw tokens on the CLI."
        ),
    )
    parser.add_argument(
        "--llm-model",
        default=DEFAULT_LLM_MODEL,
        help=f"Model name written to temporary guest-only agent configs when --llm-proxy-url is set (default: {DEFAULT_LLM_MODEL}).",
    )
    parser.add_argument(
        "--llm-proxy-check",
        action="store_true",
        help=(
            "Opt-in check verifying that inTest can reach <llm-proxy-url>/models with the bearer "
            "token using temporary guest-only config/ufo/agents.yaml and config/galaxy/agent.yaml "
            "(cleaned up on exit). When passed without --suite or --paths, runs only the proxy check."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    llm_proxy: LlmProxyConfig | None = None

    try:
        endpoint = resolve_vm_endpoint(
            vm_name=args.vm,
            cli_url=args.url,
            vm_root=args.vm_root,
        )
        llm_proxy = resolve_llm_proxy_config(
            cli_proxy_url=args.llm_proxy_url,
            token_env=args.llm_proxy_token_env,
            model=args.llm_model,
            require_proxy=args.llm_proxy_check,
        )
        suite_plan = resolve_suite_plan(
            suite=args.suite,
            paths=args.paths,
            llm_proxy_check=args.llm_proxy_check,
        )
        pip_index_url = args.pip_index_url or os.environ.get("UFO_VM_PIP_INDEX_URL")
        pip_extra_index_url = (
            args.pip_extra_index_url or os.environ.get("UFO_VM_PIP_EXTRA_INDEX_URL")
        )
        run_vm_test_suites(
            endpoint=endpoint,
            repo_root=args.repo_root,
            suite_plan=suite_plan,
            vm_work_root=args.vm_work_root,
            vm_venv=args.vm_venv,
            vm_python=args.vm_python,
            vm_bootstrap_python=args.vm_bootstrap_python,
            test_filter=args.test_filter,
            pip_index_url=pip_index_url,
            pip_extra_index_url=pip_extra_index_url,
            connect_timeout=args.connect_timeout,
            venv_timeout=args.venv_timeout,
            pytest_timeout=args.timeout,
            skip_venv_setup=args.skip_venv_setup,
            recreate_venv=args.recreate_venv,
            keep_remote=args.keep_remote,
            dry_run=args.dry_run,
            llm_proxy=llm_proxy,
            llm_proxy_check=args.llm_proxy_check,
        )
    except (VmTestRunnerError, ValueError) as exc:
        msg = redact_secret(str(exc), llm_proxy.token if llm_proxy is not None else None)
        print(f"[ufo-vm-tests] ERROR: {msg}", file=sys.stderr, flush=True)
        return 1
    except KeyboardInterrupt:
        print("[ufo-vm-tests] Interrupted.", file=sys.stderr, flush=True)
        return 130
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
