# novaMCP

Privacy-preserving, nonce-secured local MCP bridge for ChatGPT and Gemini web chats.

## Setup

### 1. Start the local bridge
```bash
cd bridge
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python server.py