# og_agentv2 — Local OS Agent

A local-first, deterministic-first Windows 10/11 desktop automation agent built around a single side-effect authorization chokepoint (`BoundaryGateway`) and a scoped Chrome Manifest V3 Native Messaging bridge.

The project is under active security hardening on branch `fix/gateway-side-effect-chokepoint` (HEAD: `fd875972614298d69f06f5dc001d0e692f9f1e90`). It is not a general-purpose unrestricted automation runner: every external, browser, UI-input, and OS-state side effect must pass through a registered `OperationSchema`, `PolicyEngine` evaluation, cancellation checks, and audit logging.

---

## 1. Project Overview

`og_agentv2` executes natural-language and CLI-driven desktop workflows on Windows while keeping local privacy boundaries and explicit user authorization enforced in code rather than prompts.

Major responsibilities are split across four layers:

- **Interface & control (`core/daemon.py`, `core/controller.py`, `ui/`)**: Provides the CLI daemon (`python -m core.daemon`), an off-GUI worker controller (`AgentController`) for the optional PySide6 tray panel (`python -m ui.tray_app`), and full-content approval dialogs (`ui/confirm_bridge.py`).
- **Orchestration (`core/workflow_engine.py`, `core/workflow_pipelines.py`, `core/llm_router.py`)**: `DynamicWorkflowRunner` manages ordered step execution, dependencies, typed `WorkflowVariables` (isolated via deep copy on timeout), bounded retries, cooperative cancellation, concurrency blocking (no overlapping side-effecting workers), and `DuplicateSendGuard` reservations (`AVAILABLE` / `IN_FLIGHT` / `COMMITTED`). It does **not** hold authorization booleans; external effects still call `BoundaryGateway`.
- **Authorization boundary (`core/boundary_gateway.py`, `core/policy_engine.py`, `core/privacy_guard.py`, `core/kill_switch.py`)**: `BoundaryGateway` is the sole owner of side-effecting drivers (`local_finder` reveal, `desktop_apps`, `browser_driver`, and injected `ai_chat_backend` / `instagram_backend`). Every registered `OperationSchema` declares exactly one effect class (`read_only_local`, `read_only_web`, `external_send`, `file_write`, `os_state`, or `ui_input`).
- **Execution adapters (`skills/`, `core/native_host.py`, `extensions/browser_bridge/`)**: Domain-specific adapters for local file discovery (SQLite FTS5 + OCR/PII scrubbing), YouTube search, read-only IMAP mail, desktop apps, and the Chrome MV3 browser bridge.

### Current Daemon Registration Scope

In `core/daemon.py`, `AgentDaemon` wires `browser_driver` (WhatsApp draft-only / Gmail read-only), `local_finder`, and `desktop_apps` into `BoundaryGateway`. It intentionally does **not** inject `ai_chat_backend` or `instagram_backend`. As a result, `ai_chat.*` and `instagram.*` operations are unregistered and fail closed in the running daemon until live browser verification succeeds.

---

## 2. Architecture

```mermaid
flowchart TD
    User["User (CLI / Tray Panel)"] --> Daemon["AgentDaemon / AgentController"]
    Daemon --> Router["LocalLLMRouter (optional Ollama 127.0.0.1:11434)"]
    Daemon --> Runner["DynamicWorkflowRunner (sequencing, retries, cancel, dedup)"]
    Router --> Gateway["BoundaryGateway (sole side-effect chokepoint)"]
    Runner --> Gateway

    Gateway --> Policy["PolicyEngine + PrivacyGuard + KillSwitch"]
    Policy --> Audit["AuditStore (SQLite data/agent_state.db)"]
    Policy --> Confirm["Approval Dialog (ui/confirm_bridge.py, Deny default)"]

    Gateway --> LocalFinder["LocalFinderSkill (FTS5 index, desktop.reveal_file)"]
    Gateway --> Desktop["DesktopAppsSkill (open_app, open_file, open_folder, focus_window)"]
    Gateway --> Driver["BrowserGatewayDriver (WhatsApp draft-only, Gmail read-only)"]
    Gateway -. "Injected in tests / adapter only (not in AgentDaemon)" .-> AIChat["BrowserChatGPTBackend"]
    Gateway -. "Protocol only (no live backend)" .-> IG["InstagramBackend"]

    Driver --> Bridge["BrowserBridgeSkill / LocalBrowserBridgeServer (127.0.0.1:47832)"]
    AIChat --> Bridge
    Bridge <-->|"Authenticated length-prefixed TCP"| NativeHost["core.native_host (stdio relay)"]
    NativeHost <-->|"Chrome Native Messaging"| BG["MV3 background.js"]
    BG <--> WA["whatsapp_content.js (draft-only)"]
    BG <--> GM["gmail_content.js (read-only)"]
    BG <--> CG["chatgpt_content.js (https://chatgpt.com/*)"]
```

### Request Execution Lifecycle

1. **Request received**: CLI command (`core/daemon.py`), tray action (`core/controller.py`), or workflow step (`core/workflow_pipelines.py`).
2. **Schema validation**: `BoundaryGateway.execute()` validates operation name, static parameter types/lengths/bounds, and exact single effect class via `OperationSchema.validate()`.
3. **Authorization & policy evaluation**: `PolicyEngine.evaluate()` checks privacy blind spots (`PrivacyGuard`), taint rules (`DENY_TAINTED`), risk tier (`safe` / `ask` / `deny` in `config/policies.yaml`), and blocks on user confirmation for `ask` actions with the full untruncated envelope.
4. **Pre-dispatch verification & execution**: `KillSwitch` checkpoint runs, cancellation events are re-checked immediately before dispatch, and destination bindings (WhatsApp chat token, ChatGPT `(origin, tab_id, document_nonce, conversation_id)`, or local file index membership) are revalidated.
5. **Result & audit**: Outcomes return explicit dispatch states (`COMPLETED`, `NOT_DISPATCHED`, or `UNCERTAIN`) and are logged to `AuditStore`. Operations whose post-dispatch outcome is unknown remain `UNCERTAIN` and are never retried automatically.

---

## 3. Security Model

### Implemented Enforcement

- **Single chokepoint**: `BoundaryGateway` enforces one effect class per `OperationSchema`. `DynamicWorkflowRunner` has no `authorized_external_side_effects` parameter and cannot authorize side effects on its own.
- **Deny-by-default approval & full envelope**: `ui/confirm_bridge.py` displays the full destination, effect, provenance, and exact message in a scrollable view with Deny as the default.
- **Taint firewall (`DENY_TAINTED`)**: Content originating from LLM output or untrusted external sources carries `used_llm=True` / `consumed_untrusted_data=True`. Non-read-only operations using tainted content are blocked by `PolicyEngine`. Extracted ChatGPT output cannot be silently reclassified as trusted.
- **One-time destination bindings (`core/boundary_gateway.py`)**:
  - `ai_chat.start_new_chat` requires a trustworthy previous active conversation identity before starting a new chat (fails closed if unknown/empty/wrong provider).
  - Polling waits for consecutive stable reads of a valid new identity before minting a one-time binding (60s TTL, max 64 entries, atomically removed via `.pop()` on submit).
  - For blank-to-blank transitions in the same tab/origin, same verified blank identity (no-op) or a new verified `document_nonce` is allowed; blank-to-existing and tab changes are rejected.
  - For `app="chatgpt"`, `_is_valid_ai_ref()` always requires `origin == "https://chatgpt.com"`, a positive non-bool integer `tab_id`, and a non-empty `document_nonce`.
- **Mandatory strict submission contract**:
  - `BoundaryGateway` inspects `submit_prompt` via `inspect.signature()` and fails closed (`DENY_POLICY`, `NOT_DISPATCHED`) if the signature is uninspectable or missing explicit `expected_destination` or `cancel_event` parameters. It never falls back to legacy `submit_prompt(app, text)` or retries on `TypeError`.
  - `submit_prompt()` must return a `SubmissionResult` with `raw_sub.ok is True` (exact boolean — `1`, `"yes"`, `False`, and bare `True` are rejected) and a non-blank validated `destination` matching the bound `(origin, tab_id, document_nonce)` (and exact `conversation_id` for existing chats). Any malformed result after dispatch is reported as `UNCERTAIN`.
- **Readback isolation**: `chatgpt_content.js::matchesReadbackDestination()` rejects blank expected destinations (`is_blank_new_chat === true`) and requires exact `origin`, `document_nonce`, and concrete `conversation_id`. `wait_for_completion()` revalidates identity on every poll iteration and returns `response_text: ""` on any mismatch.
- **Global kill switch**: `Ctrl+Alt+Shift+K` (configurable in `config/settings.yaml`) and `KillSwitch` checkpoints at `before_planning`, `before_approval`, and `before_dispatch`.
- **Cancellation & dispatch boundaries**: Cancellation is checked before approval, after approval, and after `before_dispatch`. Pre-dispatch cancellation releases reservations (`NOT_DISPATCHED` -> `AVAILABLE`); post-dispatch cancellation retains `IN_FLIGHT` and reports `UNCERTAIN`.
- **Local file safety**: `desktop.reveal_file` is gated as `os_state` / `ask` through `BoundaryGateway`, requires index membership, and rejects UNC/network paths.

### Deliberate Restrictions

- **WhatsApp is draft-only**: `whatsapp_content.js` contains no `KeyboardEvent`, `keydown`, `keypress`, `keyCode`, or Send-button click. The user manually presses Enter in WhatsApp Web.
- **Gmail is read-only**: `gmail_content.js` supports search only (`gmail.send`, `gmail.compose`, `gmail.delete` are blocked).
- **ChatGPT-to-Gemini transfer**: Blocked by `DENY_TAINTED` until a separately designed and audited human declassification policy exists.
- **Instagram automation**: Protocol/gateway schemas exist (`instagram.open_app`, `instagram.open_reels`, `instagram.inspect_reel`, `instagram.like_reel`), with no live MV3 content script or daemon registration.
- **No generic browser execution**: Allowlists exclude `eval`, `exec`, `browser.execute`, and `browser.run_javascript`.
- **No unapproved ChatGPT submissions**: Every `ai_chat.submit_prompt` requires individual `PolicyEngine` ASK approval.

---

## 4. Browser Bridge & Native Messaging

The Chrome bridge connects Python to a logged-in non-incognito Chromium browser without extracting cookies, passwords, or session tokens.

### Components

- **Extension manifest (`extensions/browser_bridge/manifest.json`)**: MV3 extension version `0.7.0`, permissions `["nativeMessaging", "tabs", "alarms", "scripting"]`, `host_permissions` strictly scoped to:
  - `https://web.whatsapp.com/*`
  - `https://mail.google.com/*`
  - `https://chatgpt.com/*`
- **Service worker (`extensions/browser_bridge/background.js`)**:
  - Connects to Native Messaging host `com.local_os_agent.bridge` with a 25s keepalive interval and 1-minute reconnect alarm.
  - Rejects incognito tabs (`blind_spot: true`).
  - Fails closed if multiple non-incognito ChatGPT tabs exist without an explicit `tab_id`.
  - Requires explicit positive `tab_id` for `CHATGPT_BOUND_COMMANDS`: `ai_chat.submit_prompt`, `ai_chat.wait_for_completion`, `ai_chat.verify_message_present`, and `ai_chat.inspect_dom`.
  - Attaches authoritative host-side `tab_id` and `origin: "https://chatgpt.com"` (never trusted from DOM) on identity, open, start-new-chat, submit, inspect-dom, and count-only list responses.
- **Content scripts**:
  - `whatsapp_content.js` — Chat search, draft composition, group media listing/download, file draft attachment (zero Send/Enter).
  - `gmail_content.js` — Read-only search across logged-in `/mail/u/0..7/` accounts.
  - `chatgpt_content.js` — Generates an unforgeable per-document `DOCUMENT_NONCE` via `crypto.randomUUID()`, validates `window.location.origin === "https://chatgpt.com"` before every command, performs final synchronous validation before Send click with no intervening `await`, and supports privacy-minimized diagnostic modes (`identity_summary_only: true`, `count_only: true`, and `ai_chat.inspect_dom`).
- **Native Messaging host (`core/native_host.py`)**: Stdio length-prefixed JSON relay locked to one exact 32-character extension ID (`^[a-p]{32}$`), authenticating to `127.0.0.1:47832` via `data/bridge_token.json`.
- **Loopback server (`skills/browser_bridge.py`)**: `LocalBrowserBridgeServer` binds to `127.0.0.1:47832` (configured in `config/settings.yaml`), writes a random 256-bit hex token atomically to `data/bridge_token.json` on `start()`, removes it on `stop()`, verifies response `id == req_id`, and strips the transport-level `id` before returning payloads to callers.

### Command Allowlists

The following commands are allowlisted across `core/native_host.py`, `skills/browser_bridge.py`, and `extensions/browser_bridge/background.js`:

- `ping`
- `whatsapp.search_chats`, `whatsapp.fill_draft`, `whatsapp.list_group_media`, `whatsapp.download_group_media_item`, `whatsapp.download_group_media`, `whatsapp.attach_file_draft`
- `gmail.search`
- `ai_chat.get_active_conversation`, `ai_chat.list_conversations`, `ai_chat.open_app`, `ai_chat.start_new_chat`, `ai_chat.open_conversation`, `ai_chat.submit_prompt`, `ai_chat.wait_for_completion`, `ai_chat.verify_message_present`, `ai_chat.inspect_dom`

### Diagnostic CLI Commands

| Command | Implementation | What it checks / proves |
|---|---|---|
| `status` | `core/daemon.py` | Displays `Browser Bridge: enabled=..., connected=..., port=...` alongside mode, hook, index, and workflow status. |
| `bridge-ping` | `BrowserBridgeSkill.ping()` | Sends `("ping", {}, timeout_sec=5.0)` over existing `_transport.send_command()`. Succeeds only when `ok is True` and `pong is True`. Proves authenticated Python -> Native Host -> MV3 service worker -> Python round-trip. |
| `chatgpt-readonly-check` | `BrowserBridgeSkill.chatgpt_readonly_check()` | Runs three strictly read-only, exact-schema, tab-pinned commands: (1) `ai_chat.get_active_conversation` with `identity_summary_only: true` (exact keys: `ok`, `origin`, `document_nonce`, `is_blank_new_chat`, `tab_id`), (2) `ai_chat.list_conversations` with `count_only: true` and captured `tab_id` (exact keys: `ok`, `origin`, `tab_id`, `conversation_count`, capped at 50), (3) `ai_chat.inspect_dom` with captured `tab_id` (exact keys: `ok`, `origin`, `document_nonce`, `tab_id`, `selectors`, `sidebar_link_count`, continuity-checked against initial `tab_id` and `document_nonce`). Prints zero titles, IDs, nonce values, or message contents. |

---

## 5. Current ChatGPT Integration Status

The project has completed a **live read-only** verification pass through:

`Python (daemon CLI) -> Native Messaging Host -> Chrome MV3 background.js -> chatgpt_content.js -> Python`

### Latest Live Read-Only Result (`fd87597`)

On a real logged-in Chrome session at commit `fd875972614298d69f06f5dc001d0e692f9f1e90` (zero prompts submitted), `chatgpt-readonly-check` reported:

```text
Native Messaging connected: True
Active ChatGPT tab: FOUND
Origin valid: True
Tab ID valid: True
Document nonce present: True
Conversation state: existing-conversation
Conversation listing count: 20

DOM diagnostics:
  Composer detected through getComposer(): True
  button[data-testid="send-button"]: False
  [data-message-author-role]: False
  nav a[href*="/c/"]: True (count=20)

Status: OK (read-only verification passed; zero prompts submitted)
```

This confirmed live Native Messaging connectivity, origin validation, tab ID validation, document nonce presence, conversation count retrieval, and composer detection via `getComposer()` (introduced in `fd87597`, replacing the legacy `#prompt-textarea`-only check that previously returned `False`).

The Send button selector remains strictly:

```javascript
button[data-testid="send-button"]
```

No fallback Send-button selector has been invented. Live Send-button detection (`button[data-testid="send-button"]: False`), message extraction (`[data-message-author-role]: False`), prompt submission, generation wait, and response readback remain **unverified**.

---

## 6. Implementation Progress and Current Status

Reconstructed from `git log` on branch `fix/gateway-side-effect-chokepoint` (22 commits ahead of `f30fd59` / `main`):

| Stage / Commit | Problem Addressed | Key Changes | Verification |
|---|---|---|---|
| `965c4e5` | WhatsApp `Reddy BMS` search misses / stale rows | Unicode/whitespace normalization and polling past stale rows in `whatsapp_content.js` & `skills/browser_bridge.py` | Unit/regression tests (`test_gateway_security_retrofit.py`) |
| `77139de`–`0d74845` | Side-effect bypasses outside `BoundaryGateway` | Removed boolean `authorized_external_side_effects`; routed AI chat, Instagram, and desktop effects through `BoundaryGateway`; scrollable untruncated approval dialog (`ui/confirm_bridge.py`) | `test_gateway_security_retrofit.py` |
| `ff90dfe`–`f22e6a6` | Unguarded ChatGPT submit, `finder_reveal` bypass, `__new_chat__` sentinel, IG nav, reveal cancel race | Added `desktop.reveal_file`, `instagram.open_app` / `open_reels`, replaced `__new_chat__` with one-time bindings, added cancel check after `before_dispatch` | `test_gateway_security_retrofit.py` |
| `68c851d`–`9ea7f28` | Stale/unstable or unknown baseline conversation binding | Added `_wait_for_new_ai_conversation()` consecutive stable-read polling and fail-closed rejection when previous active identity is unknown | `test_gateway_security_retrofit.py` |
| **Phase 6** (`102a06f`) | No real MV3 ChatGPT backend | Added `extensions/browser_bridge/chatgpt_content.js`, `skills/chatgpt_browser_backend.py`, extended `ConversationRef` with `(origin, tab_id, document_nonce, is_blank_new_chat)`, updated allowlists & `manifest.json` | Mocked + Node VM tests (`test_phase6_chatgpt_backend.py`) |
| **Phase 6.1** (`92379b0`) | Fail-open `submit_prompt` signature check, blank-to-existing transition, unbound readback | Made `expected_destination` & `cancel_event` mandatory; required full ChatGPT browser identity; rejected blank-to-existing transitions; bound `wait_for_completion` & `verify_message_present` across Python & MV3 | Mocked + Node VM tests (`test_phase6_chatgpt_backend.py`) |
| **Phase 6.2** (`04565e7`) | Bare `True` submit return, blank readback wildcard, unverified post-send ID | Required structured `SubmissionResult` with non-blank destination; removed blank readback wildcard; required verified user message + concrete conversation ID after Send | Mocked + Node VM tests (`test_phase6_chatgpt_backend.py`) |
| **Phase 6.3** (`b0b2b06`) | Truthy non-bool `SubmissionResult.ok` | Enforced `raw_sub.ok is True` in `BoundaryGateway` | `test_phase6_chatgpt_backend.py` (193 full-suite tests passed at this commit) |
| **Phase 7.2** (`4132e53`) | No safe CLI round-trip diagnostic | Added `BrowserBridgeSkill.ping()` and daemon `bridge-ping` CLI command | `test_phase72_bridge_ping.py` (204 full-suite tests passed at this commit) |
| **Phase 7.3** (`4dd4c12`) | No read-only ChatGPT identity/DOM check | Added `ai_chat.inspect_dom` and daemon `chatgpt-readonly-check` | `test_phase73_chatgpt_readonly.py` (214 full-suite tests passed at this commit) |
| **Phase 7.3.1** (`deae4c0`) | Unpinned follow-up calls in `chatgpt_readonly_check` | Pinned `tab_id` on `list_conversations` & `inspect_dom`; enforced `tab_id` & `document_nonce` continuity; Node VM test for `resolveChatGPTTab` | `test_phase73_chatgpt_readonly.py` (224 full-suite tests passed at this commit) |
| **Phase 7.3.2** (`11a9a8a`) | Diagnostic listing transferred titles/IDs | Added `count_only: true` mode in `chatgpt_content.js` & `background.js` (never reads `textContent`, capped at 50) | `test_phase73_chatgpt_readonly.py` (238 full-suite tests passed at this commit) |
| **Phase 7.3.3** (`b562ba4`) | Diagnostic identity transferred `conversation_id` & `title` | Added `identity_summary_only: true` mode returning only `{ok, origin, document_nonce, is_blank_new_chat}` | `test_phase73_chatgpt_readonly.py` (245 full-suite tests passed at this commit) |
| **Phase 7.3.4** (`09862c8`) | Extra/missing fields accepted in diagnostic responses | Enforced exact key sets on all three read-only diagnostic responses and `selectors` dict | `test_phase73_chatgpt_readonly.py` (252 full-suite tests passed at this commit) |
| **Phase 7.3.5** (`b154fec`) | Transport-level `id` leaked into exact-schema callers | `LocalBrowserBridgeServer.send_command()` verifies `id == req_id` and strips `id` before returning payload | Loopback + unit tests (254 full-suite tests passed at this commit) |
| **DOM refinement** (`fd87597`) | `handleInspectDom()` only checked legacy `#prompt-textarea` | Reused `getComposer()` so visible `main [contenteditable="true"]` is recognized; kept `button[data-testid="send-button"]` unchanged | Targeted: `node --check` PASS; `pytest tests/test_phase73_chatgpt_readonly.py -v` **50 passed in 2.18s**; live read-only check **PASS** (`getComposer(): True`, zero prompts submitted) |

---

## 7. Validation & Git Status

- **Branch**: `fix/gateway-side-effect-chokepoint` (open PR #1, not merged into `main`).
- **HEAD**: `fd875972614298d69f06f5dc001d0e692f9f1e90` (22 commits ahead, 0 behind `main` when checked).
- **CI**: No GitHub Actions push workflow runs were reported for the latest commit.

Validation categories kept distinct:

- **Latest HEAD (`fd87597`) targeted checks**:
  - `node --check extensions/browser_bridge/chatgpt_content.js`: PASS (developer-reported)
  - `python -m pytest tests/test_phase73_chatgpt_readonly.py -v`: `50 passed in 2.18s` (unit + mocked transport + loopback TCP + Node VM tests; developer-reported)
  - Full pytest suite on `fd87597`: **pending rerun**.
- **Parent commit (`b154fec`) full Windows suite**:
  - `254 passed, 0 failed, 0 skipped` (unit, gateway, concurrency, mocked browser, loopback TCP, and Node VM tests on Python 3.11.9).
- **Live browser verification**:
  - Read-only round-trip on commit `fd87597` (`status`, `bridge-ping`, `chatgpt-readonly-check`): **PASS** (`getComposer(): True`, `nav a[href*="/c/"]: True (count=20)`, zero prompts submitted).
  - Live Send-button detection (`button[data-testid="send-button"]: False`), message extraction (`[data-message-author-role]: False`), prompt submission, generation wait, and response readback: **not verified**.

---

## 8. Setup & Usage (Windows PowerShell)

Verified environment: **Windows**, **Python 3.11.9**, **Node.js** (used for `node --check` and VM tests).

### Install Dependencies

From `pyproject.toml`, required dependency is `PyYAML>=6.0.1`; optional extras are `ui` (`PySide6-Essentials`), `finder` (`pypdf`, `rapidocr-onnxruntime`, `psutil`), `supervisor` (`pywinauto`), `mail` (`keyring`), and `dev` (`pytest`).

```powershell
# Clone repository
git clone https://github.com/og-omkar-alt/og_agentv2.git
cd og_agentv2

# Activate virtual environment (if using a shared parent .venv as in original repo setup)
..\.venv\Scripts\Activate.ps1

# Editable install (add extras such as .[dev,ui] as needed)
pip install -e . --no-deps
```

*Note*: No `package.json` exists in the repository; Node.js is only used directly for syntax checks and VM tests in `pytest`.

### Register the Chrome Extension & Native Messaging Host

1. Open `chrome://extensions` in Chrome (or Brave/Edge), enable **Developer mode**, and click **Load unpacked** pointing to `extensions\browser_bridge\`.
2. Copy the 32-character Extension ID (`[a-p]{32}`).
3. Run the registration script once (writes `data\native_host\run_native_host.bat`, `data\native_host\com.local_os_agent.bridge.json`, and `HKCU\Software\{Google\Chrome,Microsoft\Edge,BraveSoftware\Brave-Browser}\NativeMessagingHosts\com.local_os_agent.bridge`):

```powershell
python scripts\register_native_host.py --extension-id <32_char_extension_id>
```

4. Reload the unpacked extension in `chrome://extensions` and open a single normal (non-incognito) logged-in tab at `https://chatgpt.com/`.

### Run Daemon & Diagnostics

```powershell
# Start CLI daemon (binds loopback bridge to 127.0.0.1:47832 and writes data\bridge_token.json)
python -m core.daemon

# Optional dark-mode tray panel (requires PySide6-Essentials)
python -m ui.tray_app
```

Inside the daemon CLI:

```text
status
bridge-ping
chatgpt-readonly-check
help
exit
```

### Run Tests & Static Checks

```powershell
# JavaScript syntax and manifest validation
node --check extensions/browser_bridge/background.js
node --check extensions/browser_bridge/chatgpt_content.js
python -c "import json; json.load(open('extensions/browser_bridge/manifest.json', encoding='utf-8')); print('manifest OK')"

# Focused ChatGPT read-only & bridge tests
python -m pytest tests/test_phase73_chatgpt_readonly.py -v

# Full Windows test suite
python -m pytest -v
```

### Troubleshooting

- **`data\bridge_token.json` missing / `connected=False`**: Start `python -m core.daemon` first (`LocalBrowserBridgeServer.start()` creates the token file and `stop()` removes it). Reload the extension in `chrome://extensions` after daemon start or code changes.
- **`Ambiguous ChatGPT tabs`**: Close extra non-incognito `https://chatgpt.com/` tabs when running initial tab discovery (`chatgpt-readonly-check` never guesses the first tab).
- **`Privacy blind spot: incognito ... tab blocked`**: Use a normal, non-incognito browser window.
- **`Browser bridge response ID mismatch`**: Reload the extension so `background.js` matches the current daemon protocol.
- **Unrecognized Send button in `chatgpt-readonly-check`**: Expected on current live ChatGPT DOM when `button[data-testid="send-button"]` is absent. Do not assume prompt submission works until live selectors are confirmed.
- **Local LLM planner (`ask`)**: Expects Ollama at `http://127.0.0.1:11434` with model `qwen3:4b` (configured in `config/settings.yaml`).

---

## 9. Project Structure

```text
og_agentv2/
├── config/
│   ├── contacts.example.yaml   # Example WhatsApp contact aliases
│   ├── policies.yaml           # Risk tiers, allow/deny patterns, blind spots
│   └── settings.yaml           # Runtime settings, bridge host/port (127.0.0.1:47832)
├── core/
│   ├── boundary_gateway.py     # Sole side-effect chokepoint & OperationSchemas
│   ├── browser_gateway_driver.py # Bound-chat WhatsApp/Gmail gateway driver
│   ├── controller.py           # Off-GUI worker controller (AgentController)
│   ├── daemon.py               # CLI daemon entry point (python -m core.daemon)
│   ├── file_index.py           # SQLite FTS5 local file index
│   ├── kill_switch.py          # Global hotkey kill switch (Ctrl+Alt+Shift+K)
│   ├── llm_router.py           # Local Ollama router + deterministic fast paths
│   ├── native_host.py          # Chrome Native Messaging stdio <-> loopback TCP relay
│   ├── policy_engine.py        # PolicyEngine, taint checks, audit redaction
│   ├── privacy_guard.py        # Foreground process/title blind-spot checks
│   ├── storage.py              # SQLite AuditStore
│   ├── workflow_engine.py      # DynamicWorkflowRunner, WorkflowVariables, DuplicateSendGuard
│   └── workflow_pipelines.py   # YouTube -> WhatsApp draft pipeline wiring
├── extensions/
│   └── browser_bridge/
│       ├── manifest.json       # MV3 manifest (WhatsApp, Gmail, ChatGPT origins only)
│       ├── background.js       # Service worker, tab resolution, Native Messaging host
│       ├── chatgpt_content.js  # Scoped ChatGPT content script (document nonce, sync guard)
│       ├── gmail_content.js    # Read-only Gmail search content script
│       └── whatsapp_content.js # Draft-only WhatsApp Web content script
├── scripts/
│   └── register_native_host.py # Windows Native Messaging manifest & HKCU registry installer
├── skills/
│   ├── ai_chat_bridge.py       # ConversationRef, SubmissionResult, AIChatBackend protocol
│   ├── browser_bridge.py       # LocalBrowserBridgeServer, BrowserBridgeSkill, ping/readonly checks
│   ├── chatgpt_browser_backend.py # BrowserTransport adapter for ChatGPT
│   ├── desktop_apps.py         # App launching, file/folder open, window focus
│   ├── instagram_reels.py      # Instagram workflow builder (no live MV3 backend)
│   ├── local_finder.py         # File/folder discovery and Explorer reveal
│   ├── mail_reader.py          # Read-only IMAP mail reader
│   ├── whatsapp_bridge.py      # Draft-only WhatsApp bridge helpers
│   └── youtube_search.py       # YouTube search adapter
├── tests/                      # 25+ pytest modules (unit, gateway, concurrency, loopback, Node VM)
├── ui/
│   ├── confirm_bridge.py       # Full-content scrollable approval dialog (Deny default)
│   ├── panel.py                # Dark-mode PySide6 panel
│   ├── theme.py                # UI theme definitions
│   └── tray_app.py             # System tray entry point
├── workflows/                  # Declarative YAML workflows (dry_run_audit, focus_mode)
└── docs/                       # AUDIT.md, GENERAL_AGENT_BOUNDARY.md, SPEC_v1.2.md
```

---

## 10. Limitations & Pending Work

### Verified
- `BoundaryGateway` chokepoint, single-effect schemas, taint firewall (`DENY_TAINTED`), cancellation propagation, `DuplicateSendGuard` reservations, and isolated `WorkflowVariables` via automated pytest suites.
- Response envelope `id` verification/stripping via loopback TCP test and strict schema enforcement in `chatgpt_readonly_check()`.
- `background.js` explicit `tab_id` enforcement, incognito blocking, and `chatgpt_content.js` read-only privacy modes (`identity_summary_only`, `count_only`, `inspect_dom`) via Node VM tests.
- Live Chrome read-only round-trip on commit `fd87597` (`Native Messaging connected: True`, `Origin valid: True`, `Tab ID valid: True`, `Document nonce present: True`, `Conversation state: existing-conversation`, `Conversation listing count: 20`, `getComposer(): True`, `nav a[href*="/c/"]: True (count=20)`) with zero prompts submitted.

### Implemented but Not Live-Verified
- `BrowserChatGPTBackend` prompt submission (`ai_chat.submit_prompt`), generation wait (`ai_chat.wait_for_completion`), and message verification (`ai_chat.verify_message_present`) against live `https://chatgpt.com`.
- Live Send-button detection (`button[data-testid="send-button"]` reported `False`) and message-turn detection (`[data-message-author-role]` reported `False`).
- Live Chrome conversation-switch, tab-mismatch, and document-reload abort paths.

### Pending
- Live identification of a reliable Send button selector (current `button[data-testid="send-button"]` returned `False`) and message-turn selector (`[data-message-author-role]` returned `False`).
- Full `python -m pytest -v` rerun on `fd87597` (most recent full-suite pass of `254 passed` was on parent commit `b154fec`).
- Wiring a verified `BrowserChatGPTBackend` into `AgentDaemon` (intentionally disabled until live checks pass).
- Real CI workflow configuration (no push workflow runs reported for `fd87597`).

### Deliberately Restricted
- WhatsApp draft-only (no Send click or Enter dispatch).
- Gmail read-only (no send/compose/delete).
- Tainted ChatGPT-to-Gemini transfers blocked (`DENY_TAINTED`).
- No ChatGPT prompt submission without individual explicit user approval.
- Instagram remains unregistered in `AgentDaemon` with no live MV3 content script.
