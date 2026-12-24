# OG Agent V2 — Repository Audit & Root-Cause Analysis

**Audit Date:** 2026-12-24  
**Repository Path:** `C:\Users\omkar\Downloads\og_agentv2-main\og_agentv2-main`  
**Git Status:** Extracted directory (no `.git` folder present; no uncommitted VCS diff available).  
**Baseline Test Result:** `python -m pytest -q` (run from repo root) → **116 passed in 13.68s** (0 failures).  
*(Note: running `pytest` from the outer wrapper directory fails 1 test `test_b1_no_backspace_or_control_chars_in_any_pattern_or_source` due to relative `Path("core/pii_scrubber.py")`.)*

---

## 1. Current Architecture

```mermaid
flowchart TD
    User["User (CLI / Tray Panel)"] --> Ctrl["AgentController (core/controller.py)"]
    User --> CLI["AgentDaemon.handle_command (core/daemon.py)"]
    Ctrl --> Router["LocalLLMRouter (core/llm_router.py)"]
    CLI --> Router
    Router -->|"Production path (_ipc_planner=True)"| GW["BoundaryGateway (core/boundary_gateway.py)"]
    GW -->|"subprocess stdin/stdout JSON"| Stub["core/planner_stub.py (5 ops only!)"]
    Stub -->|"Ollama /api/chat"| Ollama["Local Ollama (qwen3:4b)"]
    Router -.->|"Injected test path only"| Legacy["execute_intent() (13 intents)"]

    GW --> LocalFileDrv["_LocalFileDriver (PROJECT_ROOT only!)"]
    GW --> Mem["MemoryStore"]
    GW --> BGD["BrowserGatewayDriver (core/browser_gateway_driver.py)"]
    BGD --> BB["BrowserBridgeSkill (skills/browser_bridge.py)"]
    BB --> PE["PolicyEngine (core/policy_engine.py)"]
    BB -->|"TCP 127.0.0.1 + token"| NH["core/native_host.py"]
    NH -->|"Chrome Native Messaging stdio"| Ext["extensions/browser_bridge/background.js"]
    Ext --> WA["whatsapp_content.js (draft-only)"]
    Ext --> GM["gmail_content.js (read-only)"]

    CLI --> Finder["LocalFinderSkill (skills/local_finder.py)"]
    Ctrl --> Finder
    Finder --> FTS["LocalFileIndex (SQLite FTS5)"]
    CLI --> YT["YouTubeSearchSkill (skills/youtube_search.py)"]
    CLI --> WF["WorkflowEngine (core/workflows.py)"]
    CLI --> KA["KeepAwakeSkill (skills/keep_awake.py)"]
    CLI --> PS["PermissionSupervisorSkill (skills/permission_supervisor.py)"]
```

### How a user instruction travels today
1. **Tray UI (`ui/tray_app.py`, `ui/panel.py`)**: Sends `llm_ask` to `AgentController`, which runs `daemon.llm_router.ask(prompt)` on a background thread.
2. **CLI (`core/daemon.py`)**: `ask <prompt>` calls `daemon.llm_router.ask(prompt)`; deterministic commands (`find`, `yt`, `mail`, `wa`, `run`, `status`, `logs`) execute directly.
3. **Production Router Split-Brain (`core/llm_router.py`)**:
   - `AgentDaemon.__init__` always passes `boundary_gateway=self.boundary_gateway` to `LocalLLMRouter`.
   - `LocalLLMRouter.route_prompt()` checks `if not self._ipc_planner or self._ollama_chat is not _default_ollama_chat`. In production, this is **always False**, so it delegates to `BoundaryGateway.plan()` → `core/planner_stub.py`.
   - `core/planner_stub.py` only emits 5 operations: `respond`, `find_local_file`, `web_gmail.search`, `web_whatsapp.draft`, `memory.approve_entry`.
   - The rich 13-intent schema in `LocalLLMRouter._ROUTER_SYSTEM_PROMPT` (`youtube.search`, `pipeline`, `local_finder.search`, `file_to_whatsapp`, `keep_awake`, `workflow.run`, etc.) is **unreachable in production**.

---

## 2. Actual Capabilities (Verified in Code & Tests)

| Capability | Status | Evidence |
| --- | --- | --- |
| Policy gate, taint firewall, privacy blind spots, audit log | **Implemented & Tested** | `core/policy_engine.py`, `core/privacy_guard.py`, `core/storage.py` |
| Global kill switch (`Ctrl+Alt+Shift+K`) | **Implemented & Tested** | `core/kill_switch.py`, `core/daemon.py` |
| Keep-awake & isolated input-activity hook | **Implemented & Tested** | `skills/keep_awake.py`, `skills/mouse_hook.py` |
| SQLite FTS5 file index (`downloads`, `local_files`, `whatsapp`) | **Implemented (CLI/direct only)** | `core/file_index.py`, `skills/local_finder.py` |
| PII scrubbing & secret file skipping | **Implemented & Tested** | `core/pii_scrubber.py`, `skills/local_finder.py` |
| YouTube search (`ytInitialData` parser, canonical watch URL) | **Implemented (CLI/direct only)** | `skills/youtube_search.py` |
| Native Messaging host & loopback TCP bridge (auth token, 256KB cap) | **Implemented & Tested** | `core/native_host.py`, `skills/browser_bridge.py` |
| WhatsApp Web DOM search & draft-only compose (`fill_draft`) | **Implemented & Tested** | `extensions/browser_bridge/whatsapp_content.js`, `core/browser_gateway_driver.py` |
| Gmail Web multi-account read-only search | **Implemented & Tested** | `extensions/browser_bridge/gmail_content.js`, `background.js` |
| Dark-mode Qt tray panel & confirmation dialogs | **Implemented & Smoke-Tested** | `ui/tray_app.py`, `ui/panel.py`, `ui/confirm_bridge.py` |
| Static YAML workflows (`keep_awake`, `local_finder`, `wait`) | **Implemented & Tested** | `core/workflows.py` |
| IDE permission supervisor (shadow mode by default) | **Implemented & Tested** | `skills/permission_supervisor.py` |

---

## 3. Broken Capabilities & Root Causes

### A. File Finding Fails for Natural Language Queries
1. **Wrong search root in production NL path (`core/boundary_gateway.py`, `_LocalFileDriver`, lines 113–133)**:
   - `planner_stub.py` emits `find_local_file`.
   - `BoundaryGateway` routes `find_local_file` to `_LocalFileDriver(PROJECT_ROOT)`, which **only scans `og_agentv2-main` repo files**.
   - It never searches `Downloads`, `Documents`, `Desktop`, `OneDrive`, or configured project folders!
2. **Missing file types & folder discovery (`skills/local_finder.py`)**:
   - `SUPPORTED_EXTS` excludes `.pptx`, `.ppt`, `.xls`, and source-code files (`.cpp`, `.c`, `.h`, `.hpp`, `.py`, `.js`, `.ts`, `.java`, `.html`, `.css`).
   - `_extract_text()` has no `.pptx` XML extractor (PowerPoint presentations like ContentGuard slides won't match body text).
   - No folder matching/search (cannot answer "Find the folder containing my C++ DSA programs").
   - No `created_ns` (creation time) filter or `open_file()` (only `reveal_in_explorer()`).
3. **Deterministic query parser unused in production (`core/llm_router.py`, `parse_deterministic_file_query`)**:
   - `parse_deterministic_file_query()` already parses `excel`, `pdf`, `yesterday`, `today`, `downloads`, etc., but `route_prompt()` never calls it!
4. **No `.pptx` / `.xls` / code aliases in `core/file_index.py`**.

### B. YouTube → WhatsApp Fails End-to-End in Production
1. **Planner split-brain (`core/planner_stub.py`)**:
   - `PLANNER_FORMAT` and `SYSTEM` omit `youtube.search` and `pipeline` / multi-step workflows.
   - Users asking *"Search YouTube for X and send the link to friend on WhatsApp"* cannot even trigger `youtube.search` through `ask` / tray UI.
2. **No explicit multi-step workflow execution / progress tracker**:
   - `core/workflows.py` only allows 5 static actions (`keep_awake.*`, `local_finder.*`, `wait`) with no variable passing (`video_url`, `video_title`, `contact_name`, `file_path`, `source_response`, `target_conversation`), no step status progress output `[1/6] ... — SUCCESS`, no retry/recovery, and no dependency chaining.
3. **WhatsApp bridge is intentionally draft-only (existing security invariant)**:
   - Existing tests (`tests/test_boundary_gateway.py::test_extension_and_llm_router_have_no_send_or_direct_browser_dispatch_paths`) explicitly enforce that `whatsapp_content.js` contains no `whatsapp.send` / `KeyboardEvent` / `keydown` and `LocalBrowserBridgeServer` rejects `whatsapp.send`.
   - We MUST preserve these invariants while improving video selection (title/channel/position), exact canonical watch URL capture (never search URL), contact verification, duplicate-send prevention tracking, and clear step-by-step reporting that the draft is ready and awaiting manual Send / confirmation.

### C. Brave / Chromium Browser Support Missing
1. **`scripts/register_native_host.py` (lines 37–40)**:
   - Only writes Windows registry keys for **Chrome** and **Edge**.
   - Missing `Software\BraveSoftware\Brave-Browser\NativeMessagingHosts`, so Brave users cannot connect the extension.

### D. Missing Capabilities (Not Implemented Anywhere)
1. **General Multi-Application Workflow Engine**: No typed variable store, step DAG/dependencies, retry policy, progress callbacks, or cancellation tokens for dynamic cross-app workflows.
2. **ChatGPT & Gemini Adapter**: No adapter or extension content script for opening ChatGPT/Gemini, starting a new chat vs locating an existing conversation by title, waiting for generation completion, extracting response text, and transferring between apps.
3. **Instagram Adapter**: No adapter for opening Instagram Reels, locating the first visible reel, checking liked state without toggling off, and liking only when explicitly requested.
4. **Desktop Application Controller**: No unified desktop tool for launching installed apps by name, opening files with default apps, opening VS Code with a project folder, listing/focusing active windows on Windows.
5. **Structured Task Observability**: No Task ID, step-by-step status emitter (`[1/6] Step — SUCCESS`), retry counter, or structured workflow progress panel in CLI/tray.

### D. Browser Integration Scope (Honest Status)
- **WhatsApp Web & Gmail Web:** Real MV3 content scripts exist under `extensions/browser_bridge/` strictly scoped to `https://web.whatsapp.com/*` and `https://mail.google.com/*` (draft-only WhatsApp, read-only Gmail).
- **ChatGPT, Gemini, and Instagram Reels:** Implemented as tested Python adapter/workflow layers (`AIChatBackend` in `skills/ai_chat_bridge.py`, `InstagramBackend` in `skills/instagram_reels.py`). **Real MV3 content scripts are NOT yet added** because existing security tests explicitly lock `extensions/browser_bridge/manifest.json` `host_permissions` to WhatsApp and Gmail only. Separate scoped extension permissions and live browser verification are still required.

---

## 5. Production Integration Status (Updated)
- `BoundaryGateway` is now wired to `LocalFinderSkill` in `core/daemon.py` so `find_local_file` searches approved user roots (`Downloads`, `Documents`, `Desktop`, `OneDrive`, `projects`) instead of only `PROJECT_ROOT`.
- `LocalLLMRouter.route_prompt()` includes deterministic production fast-paths for clear local file queries and `YouTube -> WhatsApp` draft-only workflows.
- `AgentDaemon` exposes `yt-wa <contact> | <topic> [--channel <ch>] [--pos <n>]` backed by `DynamicWorkflowRunner` and `BoundaryGateway`.
- `DynamicWorkflowRunner._run_with_timeout()` uses per-attempt cooperative cancellation and refuses to retry any worker thread that is still alive after timeout.
- `AgentController` and `ui/panel.py` now render live `workflow_progress` step updates.

1. **Priority 1 (Complete):** Audit repo, record baseline tests (116 passed), identify root causes.
2. **Priority 2 — File Discovery & Ranking (`core/file_index.py`, `skills/local_finder.py`, `core/boundary_gateway.py`):**
   - Add `.pptx`, `.xls`, source code extensions (`.cpp`, `.c`, `.h`, `.py`, `.js`, `.ts`, `.java`, etc.) + PPTX XML text extraction + folder indexing/matching.
   - Add `ctime_ns` metadata & creation-date filter support.
   - Upgrade ranking (exact filename match > filename token match > folder match > doc_tags > body BM25 > recency).
   - Add `open_file()` and `open_folder()` (strictly validated against index / approved roots, no UNC paths).
   - Add configurable `project_folders` / `extra_roots` in `config/settings.yaml`.
   - Fix `LocalFileIndex` to support fallback live scan of approved roots when index is empty/stale.
   - Add `search_folders()` helper to find folders containing matching code/files (e.g. C++ DSA programs).
3. **Priority 3 — Multi-Application Workflow Engine & Observability (`core/workflow_engine.py`, `core/task_tracker.py`):**
   - Build a clean, reusable, typed workflow engine (`WorkflowContext`, `WorkflowStepDef`, `StepResult`, `TaskReport`, `DynamicWorkflowRunner`) integrated with the existing `PolicyEngine`, `AuditStore`, and cancellation `threading.Event`.
   - Support ordered steps, dependencies, typed validated workflow variables (`video_url`, `video_title`, `contact_name`, `file_path`, `source_response`, `target_conversation`), timeouts, bounded retries, duplicate-send prevention ledger (idempotency keys), and formatted progress lines (`[1/6] ... — SUCCESS`).
4. **Priority 4 — Unified Browser & Desktop Tool Adapters (`skills/desktop_apps.py`, `skills/ai_chat_bridge.py`, `skills/instagram_reels.py`, `scripts/register_native_host.py`):**
   - Add Brave registry key to `scripts/register_native_host.py`.
   - Add `DesktopAppsSkill` (launch configured app, open file/folder, open VS Code with folder, list/focus windows via Windows APIs).
   - Add `YouTubeSearchSkill.select_video()` (filter/rank by title, channel, explicit position; verify canonical watch URL, never return search URL).
   - Add `AIChatBridgeSkill` (adapter interface + mocked/browser-backed workflow for ChatGPT new chat → wait completion → extract response → Gemini existing conversation verification without creating a new chat).
   - Add `InstagramReelsSkill` (adapter interface + state-safe like check preventing accidental unlike toggle).
   - Register reusable workflow pipelines (`youtube_to_whatsapp`, `find_and_open_file`, `chatgpt_to_gemini`, `instagram_like_reel`) in the unified workflow engine.
5. **Priority 5 — Wire Production CLI & Controller (`core/daemon.py`, `core/controller.py`):**
   - Expose unified progress formatting, new workflow/desktop/finder commands in CLI, and preserve all existing security invariants and tests.
6. **Priority 6 — Automated Tests, Manual E2E Checklist & Final Verification:**
   - Add comprehensive test suite `tests/test_v2_workflows_and_finder.py` covering intent parsing, multi-step planning, variable passing, file discovery & ranking, folder search, ambiguous contact/video, page loading delays, missing UI elements, chat completion detection, duplicate-send prevention, failure recovery, and cancellation.
   - Run full `python -m pytest -v` and verify zero regressions.
