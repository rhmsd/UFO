# UFO Development Skill

Follow this guide when you implement or review changes in `rhmsd/UFO` inside a SoftwareFactory Stage 6 worktree.

## Architecture overview

UFO combines two tightly linked systems with shared protocol and configuration packages:

- `aip/`: Implements the Agent Interaction Protocol (WebSocket transport, binary transfer, endpoints, message schemas, and resilience).
- `config/`: Provides modular YAML loading (`config_loader.py`) and typed schemas (`config_schemas.py`) for `config/ufo/` and `config/galaxy/`, with fallback to legacy `ufo/config/`.
- `galaxy/`: Runs the UFO3 multi-device DAG orchestrator (`TaskConstellation`, `TaskStar`, `TaskStarLine`, `ConstellationAgent`, `DeviceManager`, `GalaxySession`, and the FastAPI/WebSocket backend under `galaxy/webui/`).
- `ufo/`: Runs the UFO2 Windows Desktop AgentOS (`HostAgent`, `AppAgent`, processors, state machines, `automator/` GUI+API executors, `server/` WebSocket/HTTP dispatchers, and `client/mcp/` local and HTTP MCP servers).
- `galaxy/webui/frontend/`: Contains the React 18, TypeScript, Vite, Tailwind, Zustand, and ReactFlow WebUI client.

## Security invariants

Preserve these trust boundaries on every change:

1. **Bind WebSocket and AIP identity to the connection.** Authorize `client_id` and `ClientType` from registration state in `ufo/server/services/client_connection_manager.py` and `ufo/server/ws/handler.py`. Reject duplicate live `client_id` registration. Prevent `DEVICE` peers from spoofing `CONSTELLATION` tasks. Enforce session creator ownership in `ufo/server/services/session_manager.py`.
2. **Pin resolved IPs across SSRF checks and redirects.** Validate outbound HTTP and WebSocket targets through `ufo/utils/url_security.py`, `galaxy/webui/security/`, and `aip/transport/`. Block loopback, link-local, cloud metadata (`169.254.169.254`), disallowed schemes, and private IPv6 transition addresses by default. Connect to the vetted IP addresses and revalidate redirects.
3. **Fail closed on MCP commands and file paths.** Enforce command allowlists and per-command argument policies in `ufo/client/mcp/local_servers/cli_mcp_server.py`, `ufo/client/mcp/http_servers/linux_mcp_server.py`, `ufo/client/mcp/http_servers/mobile_mcp_server.py`, and `ufo/automator/app_apis/shell/shell_client.py`. Reject `explorer.exe`, shell metacharacters, and unconfigured argument policies. Confine file writes and logs with `ufo/automator/path_validator.py` and `ufo/utils.sanitize_task_name`.
4. **Run the CONFIRM gate before action dispatch.** In `ufo/agents/processors/strategies/app_agent_processing_strategy.py` and operator states, evaluate `safe_guard` and call `interactor.sensitive_step_asker` before any command reaches `command_dispatcher.execute_commands`.
5. **Never disclose or commit secrets.** Require `GALAXY_WEBUI_API_KEY` (or explicit `start_server(api_key=...)`) and `UFO_MCP_API_KEY` from the runtime environment. Never print keys to stdout, stderr, logs, HTML, or `VITE_` frontend variables. Never edit or commit ignored config files (`config/*/agents.yaml`, `config/*/agent.yaml`, `ufo/config/config.yaml`, `ufo/config/config_llm.yaml`).

## Offline test and `inTest` VM conventions

Stage 6 runs with stripped secret environment variables and zero live LLM calls (`allowLivePaidChecks: false`). All UFO Python `pytest` suites execute inside the `inTest` Hyper-V VM over Uxer SSE via `scripts/run-vm-tests.py` so the host Python environment stays clean:

- **Keep the host Python environment untouched.** Do not install UFO Python packages on the host. `scripts/run-vm-tests.py` uses only the Python 3.10+ standard library and manages an isolated VM virtualenv at `C:\SF\ufo-venv` with a lean deterministic dependency set (excluding heavy ML/cloud packages such as `sentence-transformers`, `torch`, `faiss-cpu`, `langchain_huggingface`, and `azure-*`). If direct PyPI access is restricted inside the VM, set `UFO_VM_PIP_INDEX_URL` / `--pip-index-url` or configure `pip.ini` inside `inTest` to point at an approved internal PyPI mirror.
- **Resolve the `inTest` SSE endpoint automatically.** `scripts/run-vm-tests.py` resolves the VM URL in order: `--url`, `UXER_VM_URL`, then `C:\VM\<vm>\endpoint.json` (default `--vm inTest`).
- **Sync isolated guest workspaces without secrets.** Each run archives the candidate worktree in memory and extracts it to `C:\SF\ufo-work\run-<id>` (cleaned up automatically unless `--keep-remote` is set). The archiver strictly excludes `.git`, `__pycache__`, `.pytest_cache`, `node_modules`, `vectordb`, `documents`, `assets`, and local secret/config files (`config/*/agents.yaml`, `config/*/agent.yaml`, `ufo/config/config.yaml`, `ufo/config/config_llm.yaml`, and `.env*`).
- **Never depend on live API keys or interactive desktop windows** in unit, security, AIP, config, or WebUI tests. Tag any live or GUI-only tests with `@pytest.mark.live_llm` or `@pytest.mark.windows_gui`.
- **Use opt-in Control Plane CloudGPT proxy flags only for explicit live LLM checks.** By default, `scripts/run-vm-tests.py` stays 100% offline and zero-secret (`allowLivePaidChecks: false`): it never reads `FACTORY_LLM_PROXY_TOKEN` and never writes `config/ufo/agents.yaml` or `config/galaxy/agent.yaml`. When a human explicitly opts into live agent verification against the host SoftwareFactory Control Plane CloudGPT proxy (e.g. `http://172.23.96.1:5084/api/llm-proxy/v1`), supply `--llm-proxy-url` (or `UFO_LLM_PROXY_URL`), keep the bearer token in the host environment variable named by `--llm-proxy-token-env` (default `FACTORY_LLM_PROXY_TOKEN`, never as a CLI secret), and optionally set `--llm-model` (default `gpt-6-sol-20260922`) and `--llm-proxy-check`. The runner writes temporary, non-tracked guest-only `config/ufo/agents.yaml` and `config/galaxy/agent.yaml` strictly inside `C:\SF\ufo-work\run-<id>` inside `inTest`, redacts the token from all logs and errors, never writes credentials into the host worktree, and deletes the temporary guest configs on exit (even when `--keep-remote` is set).
- **Keep `sys.modules` stubs scoped.** Legacy security tests in `tests/security/test_ws_role_spoof.py` and `tests/security/test_ws_shared_handler_isolation.py` stub `art`, `ufo.server.services.session_manager`, `ufo.module.dispatcher`, and `ufo.utils` at import time to avoid heavy Windows/LLM imports (`pywinauto`). Because those module-level stubs omit `BasicCommandDispatcher`, `security-ws` (`tests/security`) always runs in its own isolated `pytest` process separate from `security-core`, `aip`, `unit`, and `webui`. For new tests, prefer `monkeypatch.setitem(sys.modules, ...)` or isolated fixtures instead of permanent module-level `sys.modules` writes.
- **Always pass `-p no:cacheprovider` to `pytest`** (enforced automatically by `scripts/run-vm-tests.py`) so neither the host worktree nor guest runs leave `.pytest_cache/` artifacts.
- **Do not overwrite tracked frontend `dist/` files.** `galaxy/webui/frontend/dist/` is tracked in Git and no ESLint config exists yet. Use TypeScript `--noEmit` for offline frontend validation.

## Verified offline validation commands

Run these commands from the repository root (`workingDirectory: "."`):

1. **Bootstrap frontend dependencies on host (when `galaxy/webui/frontend/**` changes):**
   ```powershell
   npm --prefix galaxy/webui/frontend ci --no-audit --no-fund
   ```
2. **Python syntax compile check on host (zero host pip deps):**
   ```powershell
   python -m compileall -q aip config galaxy ufo scripts
   ```
3. **Host unit tests for the stdlib-only VM test runner (zero host pip deps beyond pytest):**
   ```powershell
   python -m pytest -p no:cacheprovider -q tests/test_vm_test_runner.py
   ```
4. **Isolated WebSocket, session, traversal, and Mobile MCP security suite (`inTest` VM):**
   ```powershell
   python scripts/run-vm-tests.py --vm inTest --suite security-ws
   ```
5. **Core SSRF, prompt-sanitizer, MCP policy, path, and CONFIRM-gate security suite (`inTest` VM):**
   ```powershell
   python scripts/run-vm-tests.py --vm inTest --suite security-core
   ```
6. **AIP protocol and transport suite (`aip/**`, `tests/aip/**`, `inTest` VM):**
   ```powershell
   python scripts/run-vm-tests.py --vm inTest --suite aip
   ```
7. **Curated deterministic unit and config suites (`galaxy/**`, `ufo/**`, `config/**`, `tests/unit/**`, `tests/config/**`, `inTest` VM):**
   ```powershell
   python scripts/run-vm-tests.py --vm inTest --suite unit
   ```
8. **Galaxy WebUI credential hygiene suite (`galaxy/webui/**`, `tests/galaxy/webui/**`, `inTest` VM):**
   ```powershell
   python scripts/run-vm-tests.py --vm inTest --suite webui
   ```
9. **Run all five offline suites in separate isolated pytest processes (`inTest` VM):**
   ```powershell
   python scripts/run-vm-tests.py --vm inTest --suite all
   ```
10. **Run targeted regression test files inside `inTest` (plus `--dry-run`, `-k`, and `--skip-venv-setup`):**
    ```powershell
    python scripts/run-vm-tests.py --vm inTest --paths tests/test_url_security.py tests/test_server_url_ssrf.py
    python scripts/run-vm-tests.py --vm inTest --suite security-core -k "ssrf" --skip-venv-setup
    python scripts/run-vm-tests.py --vm inTest --suite all --dry-run
    ```
11. **Opt-in live CloudGPT LLM proxy check inside `inTest` (requires explicit host token env var; never used in default offline Stage 6 runs):**
    ```powershell
    # Host environment carries FACTORY_LLM_PROXY_TOKEN (never pass tokens as CLI flags or store Entra credentials in inTest)
    python scripts/run-vm-tests.py --vm inTest --llm-proxy-url http://172.23.96.1:5084/api/llm-proxy/v1 --llm-proxy-check
    python scripts/run-vm-tests.py --vm inTest --llm-proxy-url http://172.23.96.1:5084/api/llm-proxy/v1 --llm-model gpt-6-sol-20260922 --llm-proxy-check --paths tests/live/test_smoke.py
    ```
12. **Galaxy WebUI frontend typecheck on host (`galaxy/webui/frontend/**`):**
    ```powershell
    node galaxy/webui/frontend/node_modules/typescript/bin/tsc -p galaxy/webui/frontend/tsconfig.json --noEmit
    ```

Verify `git status --short` stays clean after all validation commands finish.
