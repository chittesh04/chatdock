# novaMCP

Privacy-preserving, native-messaging MCP bridge with visual diff approvals, surgical file tools, session secret re-hydration, and multi-server aggregation for ChatGPT and Gemini web chats.

## Setup

### 1. Install bridge dependencies
```bash
cd bridge
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Load the Chrome Extension & Register Native Messaging
1. Open `chrome://extensions`, enable **Developer mode**, and click **Load unpacked** pointing to the `extension/` folder.
2. Click the **novaMCP** toolbar icon to open the Chrome Side Panel.
3. Register the native messaging host (so Chrome launches `bridge/server.py --native` automatically over `stdin`/`stdout` with no open TCP port and no token pasting):
   ```bash
   python bridge/install_native_host.py --extension-id <YOUR_EXTENSION_ID>
   ```
   *(You can copy your exact Extension ID and command directly from the Side Panel setup card, or omit `--extension-id` to auto-detect unpacked Chrome/Edge installations.)*

### 3. Optional WebSocket Fallback (Remote / Docker / Non-Chrome)
If you cannot use Chrome Native Messaging, start the local WebSocket server manually:
```bash
python bridge/server.py --workspace /path/to/project
```
In the Side Panel, open **Setup -> WebSocket Fallback**, enter the URL (`ws://127.0.0.1:8765/ws`) and the printed `AUTH_TOKEN`.

## Features
- **Surgical File Editing & Secret Re-hydration**: `fs.patch_file`, `fs.replace_range`, `fs.read_lines`, `fs.grep`, `fs.move_file`, and `fs.delete_file` inspect, organize, and edit files cleanly without clobbering redacted secrets. An in-memory vault restores masked secrets locally on save and alerts you if the AI tries to copy a secret placeholder into a new or different file.
- **Multi-Server MCP Aggregator (`bridge/servers.json`)**: Launch and multiplex external `stdio` and `streamable_http` MCP servers (SQLite, Git, Playwright, PostgreSQL, Obsidian, etc.) under namespaced tools (`sqlite.query`, `git.diff`, `fs.read_file`).
- **Chrome Side Panel + Visual Diff Gate**: Dashboard, tool presets (`All`, `Coding`, `Database`, `Browser`, `Custom`), workspace switcher, granular permission policies (`Ask Writes`, `Read-Only`, `Allow Chat`, plus per-tool overrides), and color-coded `+`/`-` line diffs live in Chrome's Side Panel without blocking the chat UI.
- **`/mcp` Slash Command**: Type `/mcp <task>` directly in the ChatGPT or Gemini chat box to wrap and execute with your active MCP tools.
- **Hardened Security**: `.mcpignore` + built-in path exclusions (`.env`, `.git/`, `node_modules/`, `.ssh/`, `credentials/`, `*.key`/`*.pem`), `<tool_output untrusted="true">` tagging, Verhoeff Aadhaar + Luhn card + PAN + JWT + prefix-validated secret detectors, and an append-only `bridge/audit.jsonl` log (which never stores raw secrets).

## Tests
```bash
pytest bridge/tests -v
```
