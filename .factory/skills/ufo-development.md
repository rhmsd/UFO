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

## Offline test conventions

Stage 6 runs with stripped secret environment variables and zero live LLM calls (`allowLivePaidChecks: false`):

- **Never depend on live API keys or interactive desktop windows** in unit, security, AIP, config, or WebUI tests. Tag any live or GUI-only tests with `@pytest.mark.live_llm` or `@pytest.mark.windows_gui`.
- **Keep `sys.modules` stubs scoped.** Legacy security tests in `tests/security/test_ws_role_spoof.py` and `tests/security/test_ws_shared_handler_isolation.py` stub `art`, `ufo.server.services.session_manager`, `ufo.module.dispatcher`, and `ufo.utils` at import time to avoid heavy Windows/LLM imports (`pywinauto`). Because those module-level stubs omit `BasicCommandDispatcher`, run `tests/security` in a separate `pytest` process from full-import tests (`tests/test_server_url_ssrf.py`, `tests/test_app_agent_confirmation.py`). For new tests, prefer `monkeypatch.setitem(sys.modules, ...)` or isolated fixtures instead of permanent module-level `sys.modules` writes.
- **Always pass `-p no:cacheprovider` to `pytest`** so test runs never create `.pytest_cache/` files in the worktree.
- **Do not overwrite tracked frontend `dist/` files.** `galaxy/webui/frontend/dist/` is tracked in Git and no ESLint config exists yet. Use TypeScript `--noEmit` for offline frontend validation.

## Verified offline validation commands

Run these commands from the repository root (`workingDirectory: "."`):

1. **Bootstrap frontend dependencies (only when `galaxy/webui/frontend/**` changes and `node_modules` is absent):**
   ```powershell
   npm --prefix galaxy/webui/frontend ci --no-audit --no-fund
   ```
2. **Python syntax compile check:**
   ```powershell
   python -m compileall -q aip config galaxy ufo
   ```
3. **Isolated WebSocket, session, traversal, and Mobile MCP security suite:**
   ```powershell
   python -m pytest -p no:cacheprovider -q tests/security
   ```
4. **Core SSRF, prompt-sanitizer, MCP policy, path, and CONFIRM-gate security suite:**
   ```powershell
   python -m pytest -p no:cacheprovider -q tests/test_server_url_ssrf.py tests/test_url_security.py tests/test_prompt_sanitizer.py tests/test_cli_mcp_server_security.py tests/test_linux_mcp_command_policy.py tests/test_save_path_validation.py tests/test_shell_client_path_validation.py tests/test_app_agent_confirmation.py
   ```
5. **AIP protocol and transport suite (`aip/**`, `tests/aip/**`):**
   ```powershell
   python -m pytest -p no:cacheprovider -q tests/aip
   ```
6. **Curated deterministic unit and config suites (`galaxy/**`, `ufo/**`, `config/**`, `tests/unit/**`, `tests/config/**`):**
   ```powershell
   python -m pytest -p no:cacheprovider -q tests/unit/test_constellation_aip_migration.py tests/unit/galaxy/session/test_observer_modular_structure.py tests/unit/schema/test_automatic_id_assignment.py tests/unit/schema/test_list_dict_compatibility.py tests/unit/schema/test_optional_fields.py tests/config/test_migration.py tests/config/test_validation.py
   ```
7. **Galaxy WebUI credential hygiene suite (`galaxy/webui/**`, `tests/galaxy/webui/**`):**
   ```powershell
   python -m pytest -p no:cacheprovider -q tests/galaxy/webui/test_server_credentials.py
   ```
8. **Galaxy WebUI frontend typecheck (`galaxy/webui/frontend/**`):**
   ```powershell
   node galaxy/webui/frontend/node_modules/typescript/bin/tsc -p galaxy/webui/frontend/tsconfig.json --noEmit
   ```

Verify `git status --short` stays clean after all validation commands finish.
