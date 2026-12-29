const NATIVE_HOST_NAME = "com.novamcp.bridge";
const DEFAULT_WS_URL = "ws://127.0.0.1:8765/ws";

let nativePort = null;
let ws = null;
let connectPromise = null;
const pendingRpc = new Map();

// Live runtime state (shared between Side Panel and active chat tabs)
const sidepanelPorts = new Set();
const chatTabs = new Map(); // tabId -> { tabId, host, title, statusText, activeNonce, nudge }
const pendingApprovals = new Map(); // approvalId -> { data, resolve }
let activeApprovalQueue = [];

let bridgeState = {
  connected: false,
  transportMode: "native",
  error: "",
  version: "",
  workspace: "",
  hasMcpignore: false,
  tools: [],
  servers: [],
};

let settings = {
  transportMode: "native",
  wsUrl: DEFAULT_WS_URL,
  wsToken: "",
  activePreset: "All",
  toolOverrides: {}, // toolName -> boolean
  globalMode: "ask_writes", // ask_writes | read_only | allow_chat
  toolRules: {}, // toolName -> default | always_ask | allow_chat | deny
  slashCommandEnabled: true,
  includeWorkspaceSnapshot: true,
  autoContinueSession: true,
  autoBudget: 4,
  hardCap: 15,
  diffWrap: false,
  recentWorkspaces: [],
};

// Session-only chat grants (cleared when browser restarts or user clicks Reset Chat Grants)
let sessionChatGrants = {};
let executionLog = []; // newest first, max 120

if (chrome.sidePanel?.setPanelBehavior) {
  chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {});
}

function nextId() {
  return crypto.randomUUID ? crypto.randomUUID() : Math.random().toString(36).slice(2, 10);
}

async function loadSettings() {
  const res = await chrome.storage.local.get(["novamcp_settings", "novamcp_token"]);
  if (res.novamcp_settings && typeof res.novamcp_settings === "object") {
    settings = { ...settings, ...res.novamcp_settings };
  }
  // Migrate legacy token if present
  if (!settings.wsToken && res.novamcp_token) {
    settings.wsToken = res.novamcp_token;
  }
}

async function saveSettings(patch = {}) {
  settings = { ...settings, ...patch };
  await chrome.storage.local.set({ novamcp_settings: settings });
}

function getEffectiveTools() {
  const allTools = bridgeState.tools || [];
  const preset = settings.activePreset || "All";
  const overrides = settings.toolOverrides || {};

  return allTools.filter((t) => {
    if (preset === "Custom") {
      return overrides[t.name] !== false;
    }
    if (preset === "All") {
      return overrides[t.name] !== false;
    }
    if (t.server === "bridge") {
      return true;
    }
    if (preset === "Coding") {
      return t.category === "Coding" || t.server === "fs" || t.server === "git";
    }
    if (preset === "Database") {
      return t.category === "Database" || t.name === "fs.list_files" || t.name === "fs.read_lines";
    }
    if (preset === "Browser") {
      return t.category === "Browser";
    }
    return true;
  });
}

function getPublicState() {
  const effectiveTools = getEffectiveTools();
  const effectiveNames = new Set(effectiveTools.map((t) => t.name));
  const currentApproval = activeApprovalQueue.length ? activeApprovalQueue[0] : null;
  return {
    extensionId: chrome.runtime.id,
    bridge: bridgeState,
    settings,
    sessionChatGrants,
    effectiveToolNames: Array.from(effectiveNames),
    effectiveTools,
    tabs: Array.from(chatTabs.values()),
    pendingApproval: currentApproval,
    executionLog,
    sidepanelOpen: sidepanelPorts.size > 0,
  };
}

function broadcastState() {
  const state = getPublicState();
  for (const port of sidepanelPorts) {
    try {
      port.postMessage({ type: "STATE_UPDATE", state });
    } catch (_) {}
  }
  for (const tabId of chatTabs.keys()) {
    chrome.tabs
      .sendMessage(tabId, {
        type: "CONFIG_SYNC",
        tools: state.effectiveTools,
        slashCommandEnabled: settings.slashCommandEnabled,
        includeWorkspaceSnapshot: settings.includeWorkspaceSnapshot !== false,
        autoContinueSession: settings.autoContinueSession !== false,
        autoBudget: Number(settings.autoBudget ?? 4),
        hardCap: Number(settings.hardCap ?? 15),
        connected: bridgeState.connected,
      })
      .catch(() => {});
  }
}

function updateBadge() {
  if (!chrome.action?.setBadgeText) return;
  if (activeApprovalQueue.length > 0) {
    chrome.action.setBadgeText({ text: "!" });
    chrome.action.setBadgeBackgroundColor({ color: "#f59e0b" });
  } else {
    chrome.action.setBadgeText({ text: "" });
  }
}

function pushLog(entry) {
  executionLog.unshift({
    id: nextId(),
    timestamp: new Date().toISOString(),
    ...entry,
  });
  if (executionLog.length > 120) executionLog.length = 120;
}

function rejectAllPending(reason) {
  for (const [, p] of pendingRpc) {
    clearTimeout(p.timer);
    p.reject(new Error(reason));
  }
  pendingRpc.clear();
}

function disconnectBridge(reason = "Disconnected.") {
  if (nativePort) {
    try {
      nativePort.disconnect();
    } catch (_) {}
    nativePort = null;
  }
  if (ws) {
    try {
      ws.onclose = null;
      ws.close();
    } catch (_) {}
    ws = null;
  }
  connectPromise = null;
  rejectAllPending(reason);
  bridgeState = {
    ...bridgeState,
    connected: false,
    error: reason,
    tools: [],
    servers: [],
  };
  broadcastState();
}

function handleRpcIncoming(msg) {
  if (!msg || typeof msg !== "object") return;
  const handler = pendingRpc.get(msg.id);
  if (!handler) return;
  pendingRpc.delete(msg.id);
  clearTimeout(handler.timer);
  if (msg.error) handler.reject(new Error(msg.error));
  else handler.resolve(msg.result);
}

async function ensureNativeConnected() {
  if (nativePort) return { kind: "native", port: nativePort };
  if (connectPromise) return connectPromise;

  connectPromise = new Promise((resolve, reject) => {
    try {
      const port = chrome.runtime.connectNative(NATIVE_HOST_NAME);
      nativePort = port;

      port.onMessage.addListener((msg) => {
        handleRpcIncoming(msg);
      });

      port.onDisconnect.addListener(() => {
        const errMsg = chrome.runtime.lastError?.message || "Native messaging host disconnected.";
        if (nativePort === port) nativePort = null;
        connectPromise = null;
        rejectAllPending(errMsg);
        bridgeState = {
          ...bridgeState,
          connected: false,
          transportMode: "native",
          error: errMsg,
          tools: [],
          servers: [],
        };
        broadcastState();
      });

      connectPromise = null;
      resolve({ kind: "native", port });
    } catch (err) {
      connectPromise = null;
      reject(err);
    }
  });

  return connectPromise;
}

async function ensureWebSocketConnected() {
  const token = (settings.wsToken || "").trim();
  const baseUrl = (settings.wsUrl || DEFAULT_WS_URL).trim();
  if (!token) throw new Error("WebSocket auth token is required in fallback mode.");

  if (ws && ws.readyState === WebSocket.OPEN) {
    return { kind: "ws", socket: ws };
  }
  if (connectPromise) return connectPromise;

  const sep = baseUrl.includes("?") ? "&" : "?";
  const fullUrl = `${baseUrl}${sep}token=${encodeURIComponent(token)}`;

  connectPromise = new Promise((resolve, reject) => {
    let settled = false;
    let socket;
    try {
      socket = new WebSocket(fullUrl);
    } catch (err) {
      connectPromise = null;
      return reject(err);
    }

    socket.onopen = () => {
      ws = socket;
      settled = true;
      connectPromise = null;
      resolve({ kind: "ws", socket });
    };

    socket.onerror = () => {
      if (!settled) {
        settled = true;
        connectPromise = null;
        reject(new Error(`Could not reach WebSocket bridge at ${baseUrl}`));
      }
    };

    socket.onclose = () => {
      if (ws === socket) ws = null;
      if (!settled) {
        settled = true;
        connectPromise = null;
        reject(new Error("WebSocket bridge closed."));
      }
      rejectAllPending("WebSocket bridge closed.");
      bridgeState = {
        ...bridgeState,
        connected: false,
        transportMode: "websocket",
        error: "WebSocket bridge closed.",
        tools: [],
        servers: [],
      };
      broadcastState();
    };

    socket.onmessage = (ev) => {
      try {
        handleRpcIncoming(JSON.parse(ev.data));
      } catch (_) {}
    };
  });

  return connectPromise;
}

async function rpc(method, params = {}) {
  await loadSettings();
  const mode = settings.transportMode || "native";
  const conn = mode === "websocket" ? await ensureWebSocketConnected() : await ensureNativeConnected();
  const id = nextId();

  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      if (pendingRpc.has(id)) {
        pendingRpc.delete(id);
        reject(new Error(`Timeout calling ${method}`));
      }
    }, 30000);
    pendingRpc.set(id, { resolve, reject, timer });

    const payload = { id, method, params };
    try {
      if (conn.kind === "native") {
        conn.port.postMessage(payload);
      } else {
        conn.socket.send(JSON.stringify(payload));
      }
    } catch (err) {
      clearTimeout(timer);
      pendingRpc.delete(id);
      reject(err);
    }
  });
}

function applyBridgePayload(data) {
  const wsPath = data.workspace || "";
  if (wsPath) {
    const recents = [wsPath, ...(settings.recentWorkspaces || []).filter((p) => p !== wsPath)].slice(0, 6);
    saveSettings({ recentWorkspaces: recents }).catch(() => {});
  }
  bridgeState = {
    connected: true,
    transportMode: settings.transportMode || "native",
    error: "",
    version: data.version || "0.4.0",
    workspace: wsPath,
    hasMcpignore: Boolean(data.has_mcpignore),
    tools: data.tools || [],
    servers: data.servers || [],
  };
  broadcastState();
}

async function connectAndRefresh() {
  await loadSettings();
  try {
    const data = await rpc("tools/list", {});
    applyBridgePayload(data);
    return { ok: true, state: getPublicState() };
  } catch (err) {
    const msg = err?.message || String(err);
    bridgeState = {
      ...bridgeState,
      connected: false,
      transportMode: settings.transportMode || "native",
      error: msg,
      tools: [],
      servers: [],
    };
    broadcastState();
    return { ok: false, error: msg, state: getPublicState() };
  }
}

function requestUserApproval(approvalPayload, tabId) {
  const approvalId = nextId();
  const data = { approvalId, ...approvalPayload };
  activeApprovalQueue.push(data);
  updateBadge();
  broadcastState();

  if (sidepanelPorts.size === 0 && tabId) {
    chrome.tabs
      .sendMessage(tabId, {
        type: "SHOW_APPROVAL_HINT",
        tool: approvalPayload.tool,
      })
      .catch(() => {});
  }

  return new Promise((resolve) => {
    pendingApprovals.set(approvalId, { data, resolve });
  });
}

function getEffectiveToolRule(toolName) {
  if (sessionChatGrants[toolName]) return sessionChatGrants[toolName];
  return (settings.toolRules && settings.toolRules[toolName]) || "default";
}

function summarizeCall(call) {
  const args = call.args || {};
  if (call.tool === "fs.move_file") return `${call.tool}(${args.source || "?"} -> ${args.destination || "?"})`;
  if (args.path) return `${call.tool}(${args.path})`;
  return call.tool;
}

async function evaluateAndExecuteBatch(calls, tabId) {
  await loadSettings();
  const list = calls || [];
  const results = [];
  let approveBatchRemaining = false;

  for (let idx = 0; idx < list.length; idx++) {
    const call = list[idx];
    const callId = call.id || nextId();
    const toolName = String(call.tool || "");
    const args = call.args && typeof call.args === "object" ? call.args : {};
    const toolMeta = (bridgeState.tools || []).find((t) => t.name === toolName);
    const rule = getEffectiveToolRule(toolName);

    const isReadOnly = Boolean(
      toolMeta && toolMeta.annotations?.readOnlyHint === true && !toolMeta.annotations?.destructiveHint
    );
    const isMutating = !isReadOnly || /write|patch|replace|move|delete|exec|send/i.test(toolName);

    // 1. Check Read-Only mode & explicit Deny rules
    if (rule === "deny") {
      await rpc("audit/record", {
        event: "policy_block",
        tool: toolName,
        approval: "denied_policy",
        args,
        detail: "Blocked by per-tool deny rule",
        is_error: true,
      }).catch(() => {});
      pushLog({ tool: toolName, approval: "denied_policy", status: "blocked", detail: "Denied by tool rule" });
      broadcastState();
      results.push({
        id: callId,
        tool: toolName,
        output: `Blocked: '${toolName}' is set to Deny in novaMCP permission policy.`,
        redacted_secrets: 0,
        isError: true,
      });
      continue;
    }

    if (settings.globalMode === "read_only" && isMutating) {
      await rpc("audit/record", {
        event: "policy_block",
        tool: toolName,
        approval: "blocked",
        args,
        detail: "Blocked by Read-Only Mode",
        is_error: true,
      }).catch(() => {});
      pushLog({ tool: toolName, approval: "blocked", status: "blocked", detail: "Read-Only Mode active" });
      broadcastState();
      results.push({
        id: callId,
        tool: toolName,
        output: `Blocked: Bridge is currently in Read-Only Mode; '${toolName}' is disabled.`,
        redacted_secrets: 0,
        isError: true,
      });
      continue;
    }

    // 2. Preview mutating calls (or always_ask calls) to build visual diff & check secret-copy alerts
    let preview = null;
    if (isMutating || rule === "always_ask") {
      try {
        preview = await rpc("tools/preview", { name: toolName, arguments: args });
      } catch (err) {
        const msg = err?.message || String(err);
        pushLog({ tool: toolName, approval: "preview_error", status: "error", detail: msg });
        broadcastState();
        results.push({
          id: callId,
          tool: toolName,
          output: `Preview/validation error: ${msg}`,
          redacted_secrets: 0,
          isError: true,
        });
        continue;
      }
    }

    const alerts = Array.isArray(preview?.alerts) ? preview.alerts : [];
    const hasAlerts = alerts.length > 0;

    let needsPrompt = false;
    let approvalLabel = "auto";

    if (hasAlerts) {
      // Secret copy / overwrite alerts ALWAYS require explicit human confirmation
      needsPrompt = true;
    } else if (approveBatchRemaining && isMutating && rule !== "always_ask") {
      needsPrompt = false;
      approvalLabel = "approved_batch";
    } else if (rule === "always_ask") {
      needsPrompt = true;
    } else if (!isMutating) {
      needsPrompt = false;
      approvalLabel = "auto";
    } else if (rule === "allow_chat" || settings.globalMode === "allow_chat") {
      needsPrompt = false;
      approvalLabel = "approved_session";
    } else {
      needsPrompt = true;
    }

    if (needsPrompt) {
      const remaining = list.length - idx;
      const batchInfo =
        list.length > 1
          ? {
              index: idx + 1,
              total: list.length,
              remaining,
              remainingPreview: list.slice(idx, idx + 8).map(summarizeCall),
            }
          : null;

      const resolution = await requestUserApproval(
        {
          kind: "tool",
          tool: toolName,
          args,
          preview: preview || { kind: "args", tool: toolName, args, alerts: [] },
          forceAsk: hasAlerts,
          batchInfo,
        },
        tabId
      );
      const decision = typeof resolution === "string" ? resolution : (resolution?.decision || "deny");
      const denyReason = typeof resolution === "object" && resolution?.reason ? String(resolution.reason).trim() : "";

      if (decision === "deny") {
        await rpc("audit/record", {
          event: "approval_decision",
          tool: toolName,
          approval: "denied",
          args,
          alerts,
          detail: denyReason ? `Denied: ${denyReason}` : null,
        }).catch(() => {});
        pushLog({
          tool: toolName,
          approval: "denied",
          status: "denied",
          alerts,
          detail: denyReason || preview?.path || args?.path || "",
        });
        broadcastState();
        const denyMsg = denyReason
          ? `User DENIED execution of '${toolName}'. Feedback: ${denyReason}. Adjust your approach accordingly without retrying the rejected change.`
          : `User DENIED execution of '${toolName}'. Explain next options without retrying this exact action.`;
        results.push({
          id: callId,
          tool: toolName,
          output: denyMsg,
          redacted_secrets: 0,
          isError: true,
          deniedByUser: true,
        });
        // Cancel remaining calls in this same batch instead of re-prompting one by one
        for (let j = idx + 1; j < list.length; j++) {
          const skipped = list[j];
          results.push({
            id: skipped.id || nextId(),
            tool: String(skipped.tool || ""),
            output: denyReason
              ? `Cancelled because user denied earlier call '${toolName}' (${denyReason}).`
              : `Cancelled because user denied earlier call '${toolName}' in this batch.`,
            redacted_secrets: 0,
            isError: true,
            deniedByUser: true,
          });
        }
        break;
      }

      if (decision === "approve_batch" && !hasAlerts) {
        approveBatchRemaining = true;
        approvalLabel = "approved_batch";
      } else if (decision === "allow_chat" && !hasAlerts) {
        sessionChatGrants[toolName] = "allow_chat";
        approvalLabel = "approved_session";
      } else {
        approvalLabel = "approved_once";
      }
    }

    // 3. Execute tool call on bridge
    try {
      const res = await rpc("tools/call", {
        name: toolName,
        arguments: args,
        approval: approvalLabel,
      });
      const logDetail =
        preview?.destination ? `${preview.source} -> ${preview.destination}` : preview?.path || args?.path || "";
      pushLog({
        tool: toolName,
        approval: approvalLabel,
        status: res.isError ? "error" : "ok",
        redacted: res.redacted_secrets || 0,
        rehydrated: res.rehydrated_secrets || 0,
        truncated: Boolean(res.truncated),
        alerts: res.alerts || alerts,
        detail: logDetail,
      });
      broadcastState();
      results.push({ id: callId, tool: toolName, ...res });
    } catch (err) {
      const msg = err?.message || String(err);
      pushLog({ tool: toolName, approval: approvalLabel, status: "error", detail: msg });
      broadcastState();
      results.push({
        id: callId,
        tool: toolName,
        output: `Tool execution failed: ${msg}`,
        redacted_secrets: 0,
        isError: true,
      });
    }
  }

  return results;
}

function getPreferredChatTabId() {
  return new Promise((resolve) => {
    chrome.tabs.query({ active: true, lastFocusedWindow: true }, (tabs) => {
      if (tabs && tabs[0] && chatTabs.has(tabs[0].id)) {
        return resolve(tabs[0].id);
      }
      const ids = Array.from(chatTabs.keys());
      resolve(ids.length ? ids[ids.length - 1] : null);
    });
  });
}

chrome.tabs.onRemoved.addListener((tabId) => {
  if (chatTabs.delete(tabId)) {
    broadcastState();
  }
});

chrome.runtime.onConnect.addListener((port) => {
  if (port.name === "sidepanel") {
    sidepanelPorts.add(port);
    port.postMessage({ type: "STATE_UPDATE", state: getPublicState() });
    port.onDisconnect.addListener(() => {
      sidepanelPorts.delete(port);
      broadcastState();
    });
  }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      await loadSettings();
      const tabId = sender?.tab?.id;

      if (msg.type === "GET_STATE") {
        sendResponse({ ok: true, state: getPublicState() });
      } else if (msg.type === "CONNECT") {
        if (msg.patchSettings) {
          await saveSettings(msg.patchSettings);
        }
        disconnectBridge("Reconnecting...");
        const res = await connectAndRefresh();
        sendResponse(res);
      } else if (msg.type === "DISCONNECT") {
        disconnectBridge("Disconnected by user.");
        sendResponse({ ok: true, state: getPublicState() });
      } else if (msg.type === "AUTO_CONNECT") {
        if (bridgeState.connected) {
          sendResponse({ ok: true, state: getPublicState() });
        } else {
          const res = await connectAndRefresh();
          sendResponse(res);
        }
      } else if (msg.type === "SWITCH_WORKSPACE") {
        const data = await rpc("workspace/set", { path: msg.path, create: Boolean(msg.create) });
        applyBridgePayload(data);
        sendResponse({ ok: true, state: getPublicState() });
      } else if (msg.type === "RELOAD_SERVERS") {
        const data = await rpc("servers/reload", {});
        applyBridgePayload(data);
        sendResponse({ ok: true, state: getPublicState() });
      } else if (msg.type === "UPDATE_SETTINGS") {
        await saveSettings(msg.patch || {});
        broadcastState();
        sendResponse({ ok: true, state: getPublicState() });
      } else if (msg.type === "RESET_CHAT_GRANTS") {
        sessionChatGrants = {};
        if (settings.globalMode === "allow_chat") {
          await saveSettings({ globalMode: "ask_writes" });
        }
        broadcastState();
        sendResponse({ ok: true, state: getPublicState() });
      } else if (msg.type === "FETCH_AUDIT") {
        const data = await rpc("audit/list", { limit: msg.limit || 100 });
        sendResponse({ ok: true, entries: data.entries || [] });
      } else if (msg.type === "GET_WORKSPACE_SNAPSHOT") {
        if (
          settings.includeWorkspaceSnapshot === false ||
          !bridgeState.connected ||
          !getEffectiveTools().some((t) => t.server === "fs")
        ) {
          sendResponse({ ok: true, snapshot: null });
          return;
        }
        try {
          const snapshot = await rpc("workspace/snapshot", { limit: msg.limit || 60 });
          sendResponse({ ok: true, snapshot });
        } catch (_) {
          sendResponse({ ok: true, snapshot: null });
        }
      } else if (msg.type === "TAB_REGISTER") {
        if (tabId) {
          chatTabs.set(tabId, {
            tabId,
            host: msg.host || "",
            adapterId: msg.adapterId || "generic",
            title: msg.title || msg.host || "Chat Tab",
            statusText: msg.statusText || "Ready",
            activeNonce: msg.activeNonce || null,
            nudge: msg.nudge || null,
          });
          broadcastState();
        }
        sendResponse({
          ok: true,
          connected: bridgeState.connected,
          tools: getEffectiveTools(),
          slashCommandEnabled: settings.slashCommandEnabled,
          includeWorkspaceSnapshot: settings.includeWorkspaceSnapshot !== false,
          autoContinueSession: settings.autoContinueSession !== false,
          autoBudget: Number(settings.autoBudget ?? 4),
          hardCap: Number(settings.hardCap ?? 15),
        });
      } else if (msg.type === "TAB_STATUS") {
        if (tabId) {
          const existing = chatTabs.get(tabId) || { tabId };
          chatTabs.set(tabId, {
            ...existing,
            host: msg.host ?? existing.host,
            adapterId: msg.adapterId ?? existing.adapterId,
            title: msg.title ?? existing.title,
            statusText: msg.statusText ?? existing.statusText,
            activeNonce: msg.activeNonce !== undefined ? msg.activeNonce : existing.activeNonce,
            nudge: msg.nudge !== undefined ? msg.nudge : existing.nudge,
          });
          broadcastState();
        }
        sendResponse({ ok: true });
      } else if (msg.type === "CALL_BATCH_POLICY") {
        if (!bridgeState.connected) {
          const connRes = await connectAndRefresh();
          if (!connRes.ok) throw new Error(connRes.error || "Bridge disconnected.");
        }
        const results = await evaluateAndExecuteBatch(msg.calls || [], tabId);
        sendResponse({ ok: true, results });
      } else if (msg.type === "REQUEST_CHECKPOINT") {
        const resolution = await requestUserApproval(
          {
            kind: "checkpoint",
            tool: "Session Checkpoint",
            message: msg.message || "Continue auto-turns?",
            calls: msg.calls || [],
            forceAsk: true,
          },
          tabId
        );
        const decision = typeof resolution === "string" ? resolution : (resolution?.decision || "deny");
        sendResponse({ ok: true, approved: decision !== "deny" });
      } else if (msg.type === "RESOLVE_APPROVAL") {
        const pending = pendingApprovals.get(msg.approvalId);
        if (!pending) {
          sendResponse({ ok: false, error: "Approval request expired or not found." });
          return;
        }
        pendingApprovals.delete(msg.approvalId);
        activeApprovalQueue = activeApprovalQueue.filter((item) => item.approvalId !== msg.approvalId);
        updateBadge();
        broadcastState();
        pending.resolve({
          decision: msg.decision || "deny",
          reason: typeof msg.reason === "string" ? msg.reason.trim() : "",
        });
        sendResponse({ ok: true });
      } else if (msg.type === "FORWARD_TO_TAB") {
        const targetId = msg.tabId || (await getPreferredChatTabId());
        if (!targetId) {
          sendResponse({ ok: false, error: "No active web chat tab found (ChatGPT, Gemini, Claude, Perplexity, DeepSeek, Grok, or localhost WebUI)." });
          return;
        }
        const resp = await chrome.tabs.sendMessage(targetId, msg.payload);
        sendResponse(resp || { ok: true });
      } else {
        sendResponse({ ok: false, error: `Unknown message type: ${msg.type}` });
      }
    } catch (err) {
      sendResponse({ ok: false, error: err?.message || String(err) });
    }
  })();
  return true;
});
