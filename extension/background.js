let ws = null;
let savedToken = "";
const pending = new Map();

function nextId() {
  return Math.random().toString(36).slice(2, 10);
}

async function ensureConnected(token) {
  if (token) savedToken = token;
  if (!savedToken) {
    const stored = await chrome.storage.local.get("novamcp_token");
    savedToken = stored.novamcp_token || "";
  }
  if (!savedToken) throw new Error("No auth token configured.");

  if (ws && ws.readyState === WebSocket.OPEN) return ws;

  return new Promise((resolve, reject) => {
    const socket = new WebSocket(`ws://127.0.0.1:8765/ws?token=${encodeURIComponent(savedToken)}`);
    socket.onopen = () => {
      ws = socket;
      resolve(socket);
    };
    socket.onerror = () => reject(new Error("Could not reach local bridge on 127.0.0.1:8765"));
    socket.onclose = () => {
      if (ws === socket) ws = null;
      for (const [, p] of pending) p.reject(new Error("Bridge WebSocket closed."));
      pending.clear();
    };
    socket.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      const handler = pending.get(msg.id);
      if (handler) {
        pending.delete(msg.id);
        handler.resolve(msg.result);
      }
    };
  });
}

async function rpc(method, params = {}, token = "") {
  const socket = await ensureConnected(token);
  const id = nextId();
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    socket.send(JSON.stringify({ id, method, params }));
    setTimeout(() => {
      if (pending.has(id)) {
        pending.delete(id);
        reject(new Error(`Timeout calling ${method}`));
      }
    }, 20000);
  });
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    try {
      if (msg.type === "CONNECT") {
        await chrome.storage.local.set({ novamcp_token: msg.token });
        const data = await rpc("tools/list", {}, msg.token);
        sendResponse({ ok: true, tools: data.tools || [] });
      } else if (msg.type === "AUTO_CONNECT") {
        const stored = await chrome.storage.local.get("novamcp_token");
        if (!stored.novamcp_token) return sendResponse({ ok: false, error: "No saved token" });
        const data = await rpc("tools/list", {}, stored.novamcp_token);
        sendResponse({ ok: true, tools: data.tools || [] });
      } else if (msg.type === "CALL_BATCH") {
        const results = await Promise.all(
          msg.calls.map(async (c) => {
            try {
              const res = await rpc("tools/call", { name: c.tool, arguments: c.args || {} });
              return { id: c.id, tool: c.tool, ...res };
            } catch (err) {
              return { id: c.id, tool: c.tool, output: String(err), redacted_secrets: 0, isError: true };
            }
          })
        );
        sendResponse({ ok: true, results });
      }
    } catch (err) {
      sendResponse({ ok: false, error: err.message || String(err) });
    }
  })();
  return true;
});