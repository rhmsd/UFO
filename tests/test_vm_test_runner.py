# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Offline host unit tests for scripts/run-vm-tests.py (stdlib + pytest only)."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_RUNNER_PATH = _REPO_ROOT / "scripts" / "run-vm-tests.py"


def _load_runner_module():
    module_name = "ufo_run_vm_tests_under_test"
    spec = importlib.util.spec_from_file_location(module_name, _RUNNER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


runner = _load_runner_module()


# ---------------------------------------------------------------------------
# Endpoint resolution
# ---------------------------------------------------------------------------


def test_endpoint_resolution_priority_cli_beats_env_and_file(tmp_path: Path):
    vm_dir = tmp_path / "inTest"
    vm_dir.mkdir()
    (vm_dir / "endpoint.json").write_text(
        json.dumps({"url": "http://172.23.102.99:8769/sse"}),
        encoding="utf-8",
    )

    resolved = runner.resolve_vm_endpoint(
        vm_name="inTest",
        cli_url="http://10.0.0.5:8769",
        env={"UXER_VM_URL": "http://10.0.0.6:8769/sse"},
        vm_root=tmp_path,
    )

    assert resolved.vm_name == "inTest"
    assert resolved.sse_url == "http://10.0.0.5:8769/sse"
    assert resolved.health_url == "http://10.0.0.5:8769/health"
    assert resolved.source == "--url"


def test_endpoint_resolution_env_beats_endpoint_json(tmp_path: Path):
    vm_dir = tmp_path / "inTest"
    vm_dir.mkdir()
    (vm_dir / "endpoint.json").write_text(
        json.dumps({"url": "http://172.23.102.99:8769/sse"}),
        encoding="utf-8",
    )

    resolved = runner.resolve_vm_endpoint(
        vm_name="inTest",
        env={"UXER_VM_URL": "http://172.23.102.50:8769/"},
        vm_root=tmp_path,
    )

    assert resolved.sse_url == "http://172.23.102.50:8769/sse"
    assert resolved.health_url == "http://172.23.102.50:8769/health"
    assert resolved.source == "env:UXER_VM_URL"


def test_endpoint_resolution_reads_endpoint_json_url_and_ip_fallback(tmp_path: Path):
    vm_dir = tmp_path / "inTest"
    vm_dir.mkdir()
    (vm_dir / "endpoint.json").write_text(
        json.dumps(
            {
                "vmName": "inTest",
                "ip": "172.23.102.15",
                "url": "http://172.23.102.15:8769/sse",
                "healthUrl": "http://172.23.102.15:8769/health",
            }
        ),
        encoding="utf-8",
    )

    resolved = runner.resolve_vm_endpoint(vm_name="inTest", env={}, vm_root=tmp_path)
    assert resolved.sse_url == "http://172.23.102.15:8769/sse"
    assert resolved.health_url == "http://172.23.102.15:8769/health"
    assert resolved.source == str(vm_dir / "endpoint.json")

    # Fallback to ip + default port when 'url' is omitted
    ip_only_dir = tmp_path / "altVm"
    ip_only_dir.mkdir()
    (ip_only_dir / "endpoint.json").write_text(
        json.dumps({"ip": "172.23.102.44"}),
        encoding="utf-8",
    )
    resolved_ip = runner.resolve_vm_endpoint(vm_name="altVm", env={}, vm_root=tmp_path)
    assert resolved_ip.sse_url == "http://172.23.102.44:8769/sse"
    assert resolved_ip.health_url == "http://172.23.102.44:8769/health"


@pytest.mark.parametrize("bad_vm", ["../escape", "bad vm", "vm;calc"])
def test_endpoint_resolution_rejects_unsafe_vm_names(bad_vm: str, tmp_path: Path):
    with pytest.raises(runner.EndpointResolutionError, match="Invalid VM name"):
        runner.resolve_vm_endpoint(vm_name=bad_vm, env={}, vm_root=tmp_path)


def test_endpoint_resolution_fails_closed_when_missing_or_invalid(tmp_path: Path):
    with pytest.raises(runner.EndpointResolutionError, match="Could not resolve"):
        runner.resolve_vm_endpoint(vm_name="inTest", env={}, vm_root=tmp_path)

    with pytest.raises(runner.EndpointResolutionError, match="Invalid Uxer SSE URL"):
        runner.resolve_vm_endpoint(cli_url="ftp://172.23.102.15:8769/sse", env={}, vm_root=tmp_path)


# ---------------------------------------------------------------------------
# Archive packaging and secret/cache exclusions
# ---------------------------------------------------------------------------


def test_package_worktree_excludes_secrets_configs_and_caches(tmp_path: Path):
    included = [
        "ufo/utils/url_security.py",
        "tests/test_url_security.py",
        "scripts/run-vm-tests.py",
        "config/ufo/system.yaml",
        "config/ufo/agents.yaml.template",
        "config/galaxy/agent.yaml.template",
        "galaxy/webui/frontend/dist/index.html",
        "galaxy/webui/frontend/dist/assets/index-bundle.js",
        "pytest.ini",
    ]
    excluded = [
        ".git/config",
        "ufo/__pycache__/url_security.cpython-313.pyc",
        "ufo/orphan.pyc",
        ".pytest_cache/README.md",
        "galaxy/webui/frontend/node_modules/react/index.js",
        "vectordb/docs/example/index.faiss",
        "documents/docs/img/overview.png",
        "assets/ufo.png",
        "config/ufo/agents.yaml",
        "config/galaxy/agent.yaml",
        "config/custom/agents.yaml",
        "ufo/config/config.yaml",
        "ufo/config/config_llm.yaml",
        ".env",
        ".env.local",
        ".env.production",
        "galaxy/webui/frontend/.env.development.local",
    ]

    for rel in included + excluded:
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"content:{rel}", encoding="utf-8")

    before_files = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))
    zip_bytes, summary = runner.package_worktree(tmp_path)
    after_files = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))

    # Packaging must be strictly in-memory without leaving temp files on disk.
    assert before_files == after_files
    assert summary.file_count == len(included)

    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        archived = set(zf.namelist())

    assert archived == set(included)
    for secret_or_cache in excluded:
        assert secret_or_cache not in archived


# ---------------------------------------------------------------------------
# Suite isolation, --paths, and command construction
# ---------------------------------------------------------------------------


def test_resolve_suite_plan_all_isolates_security_ws_in_separate_invocation():
    plan = runner.resolve_suite_plan(suite="all")

    assert [inv.name for inv in plan] == [
        "security-ws",
        "security-core",
        "aip",
        "unit",
        "webui",
    ]
    assert plan[0].targets == ("tests/security",)
    assert "tests/test_server_url_ssrf.py" in plan[1].targets
    assert "tests/test_app_agent_confirmation.py" in plan[1].targets
    assert plan[2].targets == ("tests/aip",)
    assert "tests/config/test_validation.py" in plan[3].targets
    assert plan[4].targets == ("tests/galaxy/webui/test_server_credentials.py",)


def test_resolve_suite_plan_paths_and_validation_errors():
    plan = runner.resolve_suite_plan(
        paths=[r"tests\test_url_security.py", "tests/test_server_url_ssrf.py::TestSSRF"]
    )
    assert len(plan) == 1
    assert plan[0].name == "paths"
    assert plan[0].targets == (
        "tests/test_url_security.py",
        "tests/test_server_url_ssrf.py::TestSSRF",
    )

    with pytest.raises(ValueError, match="not both"):
        runner.resolve_suite_plan(suite="webui", paths=["tests/test_url_security.py"])

    with pytest.raises(ValueError, match="Unknown test suite"):
        runner.resolve_suite_plan(suite="nonexistent")

    for bad_path in (
        "../outside.py",
        r"C:\Windows\system32\calc.exe",
        "/etc/passwd",
        "-k",
        "tests/a.py && calc",
    ):
        with pytest.raises(ValueError):
            runner.resolve_suite_plan(paths=[bad_path])


def test_build_remote_pytest_command_isolation_and_filter_validation():
    cmd = runner.build_remote_pytest_command(
        run_dir=r"C:\SF\ufo-work\run-1234",
        targets=("tests/security",),
        vm_python=r"C:\SF\ufo-venv\Scripts\python.exe",
        test_filter="role_spoof or ownership",
    )

    assert 'cd /d "C:\\SF\\ufo-work\\run-1234"' in cmd
    assert 'set "PYTHONPATH=C:\\SF\\ufo-work\\run-1234"' in cmd
    assert 'set "PYTHONDONTWRITEBYTECODE=1"' in cmd
    assert 'set "GALAXY_WEBUI_API_KEY="' in cmd
    assert 'set "UFO_MCP_API_KEY="' in cmd
    assert '"C:\\SF\\ufo-venv\\Scripts\\python.exe" -m pytest -p no:cacheprovider -q tests/security' in cmd
    assert '-k "role_spoof or ownership"' in cmd

    with pytest.raises(ValueError, match="Unsupported characters"):
        runner.build_remote_pytest_command(
            run_dir=r"C:\SF\ufo-work\run-1234",
            targets=("tests/security",),
            vm_python=r"C:\SF\ufo-venv\Scripts\python.exe",
            test_filter="ok && whoami",
        )


# ---------------------------------------------------------------------------
# SSE parsing, dry-run, orchestration isolation, and error handling
# ---------------------------------------------------------------------------


def test_parse_sse_stream_and_extract_tool_json():
    raw_lines = [
        b": keepalive\r\n",
        b"event: endpoint\r\n",
        b"data: /messages/?session_id=abc123\r\n",
        b"\r\n",
        b"event: message\r\n",
        b'data: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\r\n',
        b"\r\n",
    ]
    events = list(runner.parse_sse_stream(raw_lines))
    assert events == [
        ("endpoint", "/messages/?session_id=abc123"),
        ("message", '{"jsonrpc":"2.0","id":1,"result":{"ok":true}}'),
    ]

    parsed = runner.extract_tool_json(
        {"content": [{"type": "text", "text": '{"status": "ok", "exit_code": 0}'}]},
        "uxer_manage",
    )
    assert parsed == {"status": "ok", "exit_code": 0}

    with pytest.raises(runner.McpProtocolError, match="valid JSON object"):
        runner.extract_tool_json({"content": [{"type": "text", "text": "plain error"}]}, "uxer_manage")


def test_run_vm_test_suites_dry_run_makes_no_network_calls(tmp_path: Path, monkeypatch):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_sample.py").write_text("def test_ok(): pass\n", encoding="utf-8")

    def _forbid(*_args, **_kwargs):
        raise AssertionError("Network should not be contacted during --dry-run")

    monkeypatch.setattr(runner, "check_health", _forbid)
    monkeypatch.setattr(runner, "McpSseClient", _forbid)

    endpoint = runner.EndpointResolution(
        vm_name="inTest",
        sse_url="http://172.23.102.15:8769/sse",
        health_url="http://172.23.102.15:8769/health",
        source="--url",
    )
    result = runner.run_vm_test_suites(
        endpoint=endpoint,
        repo_root=tmp_path,
        suite_plan=runner.resolve_suite_plan("all"),
        dry_run=True,
    )

    assert result["status"] == "dry-run"
    assert [item["suite"] for item in result["planned_commands"]] == list(runner.SUITE_ORDER)


def test_run_vm_test_suites_executes_isolated_processes_and_fails_on_suite_error(
    tmp_path: Path, monkeypatch
):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_sample.py").write_text("def test_ok(): pass\n", encoding="utf-8")

    recorded_execs: list[str] = []
    recorded_uploads: list[dict[str, Any]] = []

    class FakeSseClient:
        def __init__(self, *_args, **_kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def call_tool(self, name: str, arguments: dict[str, Any], timeout: float = 60.0):
            if name == "uxer_file":
                recorded_uploads.append(arguments)
                return {"content": [{"type": "text", "text": json.dumps({"status": "ok"})}]}
            if name == "uxer_manage":
                cmd = arguments["command"]
                recorded_execs.append(cmd)
                # Fail specifically on the `aip` suite to verify error aggregation + cleanup.
                if " -q tests/aip" in cmd:
                    payload = {"status": "ok", "exit_code": 1, "stdout": "1 failed in 0.5s", "stderr": ""}
                else:
                    payload = {"status": "ok", "exit_code": 0, "stdout": "5 passed in 0.2s", "stderr": ""}
                return {"content": [{"type": "text", "text": json.dumps(payload)}]}
            raise AssertionError(f"Unexpected tool: {name}")

    monkeypatch.setattr(runner, "check_health", lambda *_a, **_kw: {"status": "ok", "server": "uxer", "version": "0.1.0"})
    monkeypatch.setattr(runner, "McpSseClient", FakeSseClient)

    endpoint = runner.EndpointResolution(
        vm_name="inTest",
        sse_url="http://172.23.102.15:8769/sse",
        health_url="http://172.23.102.15:8769/health",
        source="--url",
    )

    with pytest.raises(runner.RemoteTestFailure, match=r"aip \(exit=1\)"):
        runner.run_vm_test_suites(
            endpoint=endpoint,
            repo_root=tmp_path,
            suite_plan=runner.resolve_suite_plan("all"),
            skip_venv_setup=True,
        )

    assert len(recorded_uploads) >= 1
    pytest_execs = [c for c in recorded_execs if " -m pytest " in c]
    assert len(pytest_execs) == 5
    assert " -q tests/security" in pytest_execs[0]
    assert "tests/test_server_url_ssrf.py" in pytest_execs[1]
    assert " -q tests/aip" in pytest_execs[2]
    assert "tests/config/test_validation.py" in pytest_execs[3]
    assert "tests/galaxy/webui/test_server_credentials.py" in pytest_execs[4]
    # Cleanup ran after extract + 5 suites even though a suite failed.
    assert len(recorded_execs) == 1 + 5 + 1


def test_main_returns_nonzero_on_unresolvable_endpoint(tmp_path: Path, capsys):
    rc = runner.main(["--vm", "missingVm", "--vm-root", str(tmp_path), "--dry-run"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "ERROR:" in err
    assert "missingVm" in err
