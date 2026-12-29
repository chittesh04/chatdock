let ws = null;
let connectPromise = null;
let savedToken = "";
const pending = new Map();

function nextId() {
  return crypto.randomUUID ? crypto.randomUUID() : Math.random().toString(36).slice(2, 10);
}

async function ensureConnected(token = "") {
  let activeToken = token || savedToken;
  if (!activeToken) {
    const stored = await chrome.storage.local.get("novamcp_token");
    activeToken = stored.novamcp_token || "";
  }
  if (!activeToken) throw new Error("No auth token configured.");

  if (ws && ws.readyState === WebSocket.OPEN) {
    if (activeToken === savedToken) return ws;
    ws.onclose = null;
    ws.close();
    ws = null;
  }

  if (connectPromise) return connectPromise;

  connectPromise = new Promise((resolve, reject) => {
    let settled = false;
    const socket = new WebSocket(`ws://127.0.0.1:8765/ws?token=${encodeURIComponent(activeToken)}`);

    socket.onopen = () => {
      ws = socket;
      savedToken = activeToken;
      settled = true;
      connectPromise = null;
      resolve(socket);
    };

    socket.onerror = () => {
      if (!settled) {
        settled = true;
        connectPromise = null;
        reject(new Error("Could not reach local bridge on 127.0.0.1:8765"));
      }
    };

    socket.onclose = () => {
      if (ws === socket) ws = null;
      if (!settled) {
        settled = true;
        connectPromise = null;
        reject(new Error("Bridge WebSocket closed."));
      }
      for (const [, p] of pending) {
        clearTimeout(p.timer);
        p.reject(new Error("Bridge WebSocket closed."));
      }
      pending.clear();
    };

    socket.onmessage = (ev) => {
      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      const handler = pending.get(msg.id);
      if (!handler) return;
      pending.delete(msg.id);
      clearTimeout(handler.timer);
      if (msg.error) handler.reject(new Error(msg.error));
      else handler.resolve(msg.result);
    };
  });

  return connectPromise;
}

async function rpc(method, params = {}, token = "") {
  const socket = await ensureConnected(token);
  const id = nextId();
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      if (pending.has(id)) {
        pending.delete(id);
        reject(new Error(`Timeout calling ${method}`));
      }
    }, 20000);
    pending.set(id, { resolve, reject, timer });
    socket.send(JSON.stringify({ id, method, params }));
  });
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    try {
      if (msg.type === "CONNECT") {
        const token = (msg.token || "").trim();
        if (!token) return sendResponse({ ok: false, error: "Auth token is required." });
        const data = await rpc("tools/list", {}, token);
        await chrome.storage.local.set({ novamcp_token: token });
        sendResponse({ ok: true, tools: data.tools || [] });
      } else if (msg.type === "AUTO_CONNECT") {
        const stored = await chrome.storage.local.get("novamcp_token");
        if (!stored.novamcp_token) return sendResponse({ ok: false, error: "No saved token" });
        const data = await rpc("tools/list", {}, stored.novamcp_token);
        sendResponse({ ok: true, tools: data.tools || [] });
      } else if (msg.type === "CALL_BATCH") {
        const results = await Promise.all(
          (msg.calls || []).map(async (c) => {
            try {
              const res = await rpc("tools/call", { name: c.tool, arguments: c.args || {} });
              return { id: c.id, tool: c.tool, ...res };
            } catch (err) {
              return { id: c.id, tool: c.tool, output: String(err), redacted_secrets: 0, isError: true };
            }
          })
        );
        sendResponse({ ok: true, results });
      } else {
        sendResponse({ ok: false, error: `Unknown message type: ${msg.type}` });
      }
    } catch (err) {
      sendResponse({ ok: false, error: err.message || String(err) });
    }
  })();
  return true;
});