(() => {
  if (window.__novaMCP_LOADED__) return;
  window.__novaMCP_LOADED__ = true;

  // ---------- Session State ----------
  let connectedTools = [];
  let activeNonce = null;
  let waitingForReply = false;
  let minAssistantIndex = 0;

  let autoTurns = 0;
  let totalTurns = 0;
  let consecutiveErrors = 0;
  let parseErrors = 0;
  let callHistory = [];

  let prevSeenText = "";
  let stableTicks = 0;
  let lastHandledText = "";
  let isProcessing = false;

  // Custom Picker State (persisted per hostname)
  const PICKER_KEY = `novamcp_picker_${location.hostname}`;
  let savedEditorSelector = "";
  let pickedEditorEl = null;
  let pickerActive = false;

  const AUTO_BUDGET = 4;
  const HARD_CAP = 15;
  const SETTLE_TARGET = 3;

  function genNonce() {
    const arr = new Uint8Array(3);
    crypto.getRandomValues(arr);
    return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  // ---------- Semantic Chat DOM Adapters + Picker Support ----------
  const isGemini = location.hostname.includes("gemini.google.com");

  function getActiveRoot() {
    if (isGemini) return document;
    return document.querySelector('[data-app-shell-active-page="true"]') || document;
  }

  function isVisible(el) {
    if (!el) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function findVisible(selectors) {
    const roots = [getActiveRoot()];
    if (roots[0] !== document) roots.push(document);

    for (const root of roots) {
      for (const sel of selectors) {
        try {
          const els = root.querySelectorAll(sel);
          for (const el of els) {
            if (isVisible(el)) return el;
          }
        } catch (_) {}
      }
    }
    return null;
  }

  function getEditor() {
    if (pickedEditorEl && document.contains(pickedEditorEl) && isVisible(pickedEditorEl)) {
      return pickedEditorEl;
    }
    if (savedEditorSelector) {
      const custom = findVisible([savedEditorSelector]);
      if (custom) return custom;
    }
    if (isGemini) {
      return findVisible([
        'div.ql-editor[contenteditable="true"]',
        'rich-textarea [contenteditable]',
        '[role="textbox"][contenteditable]',
      ]);
    }
    return findVisible([
      "#prompt-textarea",
      'textarea[name="prompt-textarea"]',
      'div.ProseMirror[contenteditable]',
      '[role="textbox"][contenteditable]',
      'form [contenteditable]:not([contenteditable="false"])',
      "form textarea",
      "main textarea",
      '[contenteditable]:not([contenteditable="false"])',
    ]);
  }

  function getSendButton(editor) {
    if (isGemini) {
      return findVisible(['button[aria-label*="Send"]', "button.send-button"]);
    }
    const standard = findVisible([
      'button[data-testid="send-button"]',
      'button[aria-label*="Send"]',
      'button[type="submit"]',
    ]);
    if (standard) return standard;

    const scope = editor?.closest("form") || editor?.parentElement?.parentElement;
    if (scope) {
      const btns = scope.querySelectorAll("button");
      for (const b of btns) {
        const label = (b.getAttribute("aria-label") || b.textContent || "").toLowerCase();
        if (isVisible(b) && !b.disabled && !/attach|upload|voice|mic|plus|add|record/.test(label)) {
          return b;
        }
      }
    }
    return null;
  }

  function isStreaming() {
    return Boolean(
      findVisible([
        'button[data-testid="stop-button"]',
        'button[aria-label*="Stop generating"]',
        'button[aria-label*="Stop streaming"]',
        'button[aria-label="Stop"]',
        'mat-icon[fonticon="stop"]',
        '[aria-busy="true"]',
      ])
    );
  }

  function getAssistantNodes() {
    const roots = [getActiveRoot()];
    if (roots[0] !== document) roots.push(document);

    for (const root of roots) {
      if (isGemini) {
        const responses = root.querySelectorAll("model-response");
        if (responses.length > 0) return Array.from(responses);
        const legacy = root.querySelectorAll(".model-response-text");
        if (legacy.length > 0) return Array.from(legacy);
        continue;
      }

      const chatGptTiers = [
        '[data-turn="assistant"]',
        '[data-message-author-role="assistant"]',
        '[data-chatgpt-search-unit-key$=":assistant"]',
        '[data-content-search-unit-key$=":assistant"]',
        '[data-markdown-text-style="assistant-message"]',
        'li[data-message-role="assistant"]',
      ];

      for (const sel of chatGptTiers) {
        const found = root.querySelectorAll(sel);
        if (found.length > 0) return Array.from(found);
      }

      const turns = Array.from(root.querySelectorAll('[data-testid^="conversation-turn-"], article, main section'));
      const fallback = turns.filter((el) => {
        if (el.matches('[data-turn="user"]') || el.querySelector('[data-message-author-role="user"]')) return false;
        return Boolean(
          el.querySelector('.markdown, .prose, button[data-testid="copy-turn-action-button"], button[aria-label*="Good response"]')
        );
      });
      if (fallback.length > 0) return fallback;
    }
    return [];
  }

  function extractNodeText(node) {
    if (!node) return "";
    if (isGemini) {
      const mc = node.querySelector("message-content");
      return (mc ? mc.innerText : node.innerText || "").trim();
    }
    const mdNodes = node.querySelectorAll('.markdown, [data-markdown-text-style="assistant-message"]');
    if (mdNodes.length > 0) {
      const joined = Array.from(mdNodes).map((el) => el.innerText).join("\n").trim();
      if (joined) return joined;
    }
    return (node.innerText || "").trim();
  }

  async function injectAndSend(text) {
    const editor = getEditor();
    if (!editor) throw new Error('Chat input box not found — click "Pick" and click the chat box.');

    editor.focus();
    const isInputOrTextarea = editor.tagName === "TEXTAREA" || editor.tagName === "INPUT";

    if (isInputOrTextarea) {
      const proto = editor.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      const nativeSetter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
      if (nativeSetter) nativeSetter.call(editor, text);
      else editor.value = text;
      editor.dispatchEvent(new Event("input", { bubbles: true }));
      editor.dispatchEvent(new Event("change", { bubbles: true }));
    } else {
      document.execCommand("selectAll", false, null);
      const inserted = document.execCommand("insertText", false, text);

      if (!inserted || !(editor.innerText || "").trim()) {
        const dt = new DataTransfer();
        dt.setData("text/plain", text);
        editor.dispatchEvent(new ClipboardEvent("paste", { bubbles: true, cancelable: true, clipboardData: dt }));
      }

      if (!(editor.innerText || "").trim()) {
        editor.textContent = text;
        editor.dispatchEvent(new InputEvent("input", { bubbles: true, data: text }));
      }
    }

    for (let i = 0; i < 15; i++) {
      await new Promise((r) => setTimeout(r, 100));
      const btn = getSendButton(editor);
      if (btn && !btn.disabled && btn.getAttribute("aria-disabled") !== "true") {
        btn.click();
        return;
      }
    }

    editor.dispatchEvent(
      new KeyboardEvent("keydown", { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true })
    );
  }

  // ---------- Visual Element Picker Logic ----------
  function isEditableElement(el) {
    if (!el || el.nodeType !== 1) return false;
    if (el.tagName === "TEXTAREA") return true;
    if (el.tagName === "INPUT" && !["hidden", "button", "submit", "checkbox", "radio", "file"].includes(el.type)) return true;
    if (el.isContentEditable) return true;
    if (el.getAttribute("role") === "textbox") return true;
    return false;
  }

  function resolveEditableTarget(startEl) {
    if (!startEl || startEl.nodeType !== 1) return null;
    if (isEditableElement(startEl)) {
      const hostEditable = startEl.closest('[contenteditable="true"], [contenteditable="plaintext-only"], [role="textbox"]');
      return hostEditable || startEl;
    }

    const ancestorEditable = startEl.closest(
      'textarea, [contenteditable="true"], [contenteditable="plaintext-only"], [role="textbox"]'
    );
    if (ancestorEditable && isVisible(ancestorEditable)) return ancestorEditable;

    let container = startEl;
    for (let depth = 0; depth < 3 && container; depth++) {
      const inner = container.querySelector(
        'textarea, [contenteditable="true"], [contenteditable="plaintext-only"], [role="textbox"]'
      );
      if (inner && isVisible(inner)) return inner;
      container = container.parentElement;
    }
    return null;
  }

  function buildUniqueSelector(el) {
    const isDynamicId = (id) => !id || /^:r|^radix-|^headlessui-|\d{5,}/i.test(id);
    if (!isDynamicId(el.id)) {
      const s = `#${CSS.escape(el.id)}`;
      if (document.querySelectorAll(s).length === 1) return s;
    }
    const testId = el.getAttribute("data-testid");
    if (testId) {
      const s = `[data-testid="${CSS.escape(testId)}"]`;
      if (document.querySelectorAll(s).length === 1) return s;
    }
    const name = el.getAttribute("name");
    if (name) {
      const s = `${el.tagName.toLowerCase()}[name="${CSS.escape(name)}"]`;
      if (document.querySelectorAll(s).length === 1) return s;
    }

    const parts = [];
    let cur = el;
    for (let i = 0; i < 5 && cur && cur !== document.body; i++) {
      const tag = cur.tagName.toLowerCase();
      if (!isDynamicId(cur.id)) {
        parts.unshift(`#${CSS.escape(cur.id)}`);
        break;
      }
      const parent = cur.parentElement;
      if (!parent) {
        parts.unshift(tag);
        break;
      }
      const sameTagSiblings = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);
      if (sameTagSiblings.length === 1) parts.unshift(tag);
      else parts.unshift(`${tag}:nth-of-type(${sameTagSiblings.indexOf(cur) + 1})`);

      const candidate = parts.join(" > ");
      try {
        if (document.querySelector(candidate) === el) return candidate;
      } catch (_) {}
      cur = parent;
    }
    return parts.join(" > ");
  }

  const highlightBox = document.createElement("div");
  highlightBox.style.cssText =
    "display:none;position:fixed;pointer-events:none;z-index:2147483646;border-radius:8px;box-sizing:border-box;transition:all 50ms ease;";
  document.documentElement.appendChild(highlightBox);

  function stopPicker(statusMsg) {
    pickerActive = false;
    highlightBox.style.display = "none";
    window.removeEventListener("mousemove", onPickerMove, true);
    window.removeEventListener("click", onPickerClick, true);
    window.removeEventListener("keydown", onPickerKey, true);
    $("pickBtn").textContent = "Pick";
    $("pickBtn").classList.remove("picking");
    if (statusMsg) setStatus(statusMsg);
  }

  function onPickerMove(e) {
    if (!pickerActive || e.composedPath().includes(host)) {
      highlightBox.style.display = "none";
      return;
    }
    const resolved = resolveEditableTarget(e.target);
    const boxTarget = resolved || e.target;
    const rect = boxTarget.getBoundingClientRect();
    highlightBox.style.display = "block";
    highlightBox.style.left = `${rect.left}px`;
    highlightBox.style.top = `${rect.top}px`;
    highlightBox.style.width = `${rect.width}px`;
    highlightBox.style.height = `${rect.height}px`;
    highlightBox.style.border = resolved ? "2px solid #10b981" : "2px dashed #38bdf8";
    highlightBox.style.background = resolved ? "rgba(16,185,129,0.14)" : "rgba(56,189,248,0.10)";
  }

  function onPickerClick(e) {
    if (!pickerActive || e.composedPath().includes(host)) return;
    e.preventDefault();
    e.stopPropagation();
    e.stopImmediatePropagation();

    const target = resolveEditableTarget(e.target);
    if (!target) {
      setStatus("Not a text input — click inside the chat box (or press Esc).");
      return;
    }

    pickedEditorEl = target;
    savedEditorSelector = buildUniqueSelector(target);
    chrome.storage.local.set({ [PICKER_KEY]: savedEditorSelector });
    target.focus();
    stopPicker(`🎯 Chat box locked! (${target.tagName.toLowerCase()})`);
  }

  function onPickerKey(e) {
    if (pickerActive && e.key === "Escape") {
      e.preventDefault();
      stopPicker("Picker cancelled.");
    }
  }

  function startPicker() {
    pickerActive = true;
    $("pickBtn").textContent = "Cancel";
    $("pickBtn").classList.add("picking");
    setStatus("🎯 Click inside the chat input box (Esc to cancel)...");
    window.addEventListener("mousemove", onPickerMove, true);
    window.addEventListener("click", onPickerClick, true);
    window.addEventListener("keydown", onPickerKey, true);
  }

  // ---------- Bridge-Framed Multi-Turn JSON Nonce Protocol ----------
  function buildToolPrompt(userText) {
    activeNonce = genNonce();
    autoTurns = 0;
    totalTurns = 0;
    consecutiveErrors = 0;
    parseErrors = 0;
    callHistory = [];
    prevSeenText = "";
    stableTicks = 0;
    lastHandledText = "";

    const sigs = connectedTools
      .map((t, i) => {
        const mode = t.annotations?.destructiveHint ? "WRITE" : "READ";
        const props = Object.keys(t.inputSchema?.properties || {}).join(", ");
        return `${i + 1}. ${t.name}(${props}) [${mode}] - ${t.description}`;
      })
      .join("\n");

    return `[CLIENT BRIDGE ACTIVE: novaMCP | NONCE=${activeNonce}]
HOW THIS WORKS: You do NOT need native filesystem access. My local browser extension (novaMCP) is actively watching this chat, will intercept your JSON request below, run it on my machine, and paste the output back to you in the next turn.
Never say "I am unable to access tools" and never ask me to upload files manually.

Available bridge actions:
${sigs}

RESPONSE RULES:
1. To call 1 or more bridge actions, reply ONLY with raw JSON matching this shape (no extra prose):
{"novamcp_nonce":"${activeNonce}","calls":[{"id":"1","tool":"tool_name","args":{}}]}
2. Multi-step tasks use multiple JSON turns (e.g. fs.list_files -> fs.read_file -> fs.write_file). Never write status filler like "I'll inspect it next" while steps remain.
3. Reply in plain text (with NO JSON) ONLY when all steps are 100% complete.

MY TASK:
${userText}`;
  }

  // ---------- Brace-Balanced JSON + Nonce Extractor ----------
  function tryParseJson(candidate) {
    try {
      return JSON.parse(candidate);
    } catch (_) {
      const repaired = candidate
        .replace(/[\u201C\u201D]/g, '"')
        .replace(/,\s*([}\]])/g, "$1");
      return JSON.parse(repaired);
    }
  }

  function extractToolPayload(text, expectedNonce) {
    let sawAttemptForNonce = false;

    for (let i = 0; i < text.length; i++) {
      if (text[i] !== "{") continue;

      let depth = 0;
      let inString = false;
      let escaped = false;

      for (let j = i; j < text.length; j++) {
        const ch = text[j];
        if (escaped) { escaped = false; continue; }
        if (ch === "\\" && inString) { escaped = true; continue; }
        if (ch === '"') { inString = !inString; continue; }
        if (inString) continue;

        if (ch === "{") depth++;
        else if (ch === "}") {
          depth--;
          if (depth === 0) {
            const candidate = text.slice(i, j + 1);
            if (candidate.includes(expectedNonce) && candidate.includes("calls")) {
              sawAttemptForNonce = true;
            }
            try {
              const obj = tryParseJson(candidate);
              if (
                obj &&
                obj.novamcp_nonce === expectedNonce &&
                Array.isArray(obj.calls) &&
                obj.calls.length > 0
              ) {
                return { status: "FOUND", calls: obj.calls };
              }
            } catch (_) {}
            break;
          }
        }
      }
    }

    if (sawAttemptForNonce) return { status: "MALFORMED" };
    return { status: "NONE" };
  }

  // ---------- Shadow DOM Floating Control & Approval UI ----------
  const host = document.createElement("div");
  host.style.cssText = "position:fixed;bottom:20px;right:20px;z-index:2147483647;font-family:system-ui,sans-serif;";
  document.documentElement.appendChild(host);
  const shadow = host.attachShadow({ mode: "open" });

  shadow.innerHTML = `
    <style>
      .card { width: 350px; background: #0f172a; color: #f8fafc; border: 1px solid #334155;
              border-radius: 12px; padding: 12px; box-shadow: 0 12px 32px rgba(0,0,0,0.5); font-size: 13px; }
      .row { display: flex; gap: 6px; align-items: center; margin-bottom: 8px; }
      .title { font-weight: 700; font-size: 14px; flex: 1; }
      .ver { color: #38bdf8; font-size: 11px; font-weight: 600; }
      .dot { width: 9px; height: 9px; border-radius: 50%; background: #ef4444; flex-shrink: 0; }
      .dot.on { background: #10b981; }
      input, textarea { width: 100%; box-sizing: border-box; background: #1e293b; color: #fff;
                        border: 1px solid #334155; border-radius: 6px; padding: 7px; font-size: 12px; font-family: inherit; }
      button { background: #2563eb; color: #fff; border: none; border-radius: 6px; padding: 7px 9px;
               cursor: pointer; font-weight: 600; font-size: 12px; }
      button:hover { filter: brightness(1.1); }
      button.danger { background: #dc2626; }
      button.ok { background: #059669; }
      button.muted { background: #334155; }
      button.warn { background: #b45309; }
      button.picking { background: #0891b2; }
      .status { font-size: 11px; color: #94a3b8; margin-top: 7px; min-height: 16px; word-break: break-word; }
      .badge { display: inline-block; background: #064e3b; color: #6ee7b7; padding: 2px 8px;
               border-radius: 99px; font-size: 11px; margin-top: 6px; }
      .gate { margin-top: 10px; padding: 10px; background: #1e293b; border: 1px solid #f59e0b; border-radius: 8px; }
      pre { background: #020617; padding: 6px; border-radius: 6px; overflow: auto; max-height: 120px; font-size: 11px; margin: 6px 0; }
    </style>
    <div class="card">
      <div class="row">
        <div id="dot" class="dot"></div>
        <div class="title">novaMCP <span id="verLabel" class="ver"></span></div>
        <span id="toolCount" style="font-size:11px;color:#94a3b8;">0 tools</span>
      </div>
      <div class="row">
        <input id="tokenInput" type="password" placeholder="Paste bridge AUTH TOKEN" />
        <button id="connectBtn">Connect</button>
      </div>
      <textarea id="promptBox" rows="2" placeholder="Ask with local MCP tools..."></textarea>
      <div class="row" style="margin-top:6px;margin-bottom:0;">
        <button id="sendBtn" style="flex:1;">Send via novaMCP</button>
        <button id="pickBtn" class="muted" title="Click to select chat input box">Pick</button>
        <button id="checkBtn" class="muted" title="Force scan latest reply">Check</button>
        <button id="stopBtn" class="muted" title="Stop waiting">Stop</button>
      </div>
      <div id="status" class="status">Disconnected. Start bridge/server.py first.</div>
      <div id="badgeArea"></div>
      <div id="nudgeArea"></div>
      <div id="gateArea"></div>
    </div>
  `;

  const $ = (id) => shadow.getElementById(id);
  const setStatus = (msg) => { $("status").textContent = msg; };
  $("verLabel").textContent = `v${chrome.runtime.getManifest?.().version || "0.3.4"}`;

  function sendRuntimeMessage(payload) {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(payload, (res) => {
        if (chrome.runtime.lastError) resolve({ ok: false, error: chrome.runtime.lastError.message });
        else resolve(res);
      });
    });
  }

  function showRedactionBadge(n) {
    const area = $("badgeArea");
    area.textContent = "";
    if (n > 0) {
      const badge = document.createElement("div");
      badge.className = "badge";
      badge.textContent = `🛡️ ${n} secret(s) masked locally`;
      area.appendChild(badge);
    }
  }

  function showNudgeOption(show, isRefusal = false) {
    const area = $("nudgeArea");
    area.textContent = "";
    if (!show) return;

    const wrap = document.createElement("div");
    wrap.style.marginTop = "6px";

    const btn = document.createElement("button");
    btn.className = isRefusal ? "warn" : "muted";
    btn.style.cssText = "width:100%;font-size:11px;padding:6px;";
    btn.textContent = isRefusal
      ? "⚠️ Model refused tools? Click to Clarify Bridge & Retry"
      : "Paused mid-task? Click to Continue Next Tool Step";
    btn.onclick = async () => {
      showNudgeOption(false);
      setStatus("Clarifying bridge mode & requesting JSON call...");
      const firstTool = connectedTools[0]?.name || "fs.list_files";
      const msg = isRefusal
        ? `[NOVAMCP_BRIDGE_INFO | NONCE=${activeNonce}] You do NOT need native file permissions. My local browser extension executes your JSON call on my machine and pastes the result here. Do NOT ask me to upload files. Reply ONLY with the first JSON call now:\n{"novamcp_nonce":"${activeNonce}","calls":[{"id":"1","tool":"${firstTool}","args":{}}]}`
        : `[NOVAMCP_CONTINUE | NONCE=${activeNonce}] Do not narrate future steps. Output the next raw JSON tool call immediately using nonce "${activeNonce}".`;
      await sendResultAndWait(msg);
    };

    wrap.appendChild(btn);
    area.appendChild(wrap);
  }

  function askHumanDecision(title, detailJson, approveLabel = "Approve") {
    return new Promise((resolve) => {
      const area = $("gateArea");
      area.textContent = "";
      const gate = document.createElement("div");
      gate.className = "gate";

      const heading = document.createElement("div");
      heading.style.cssText = "font-weight:700;color:#fbbf24;margin-bottom:4px;";
      heading.textContent = `⚠️ ${title}`;

      const pre = document.createElement("pre");
      pre.textContent = detailJson;

      const row = document.createElement("div");
      row.className = "row";
      row.style.marginBottom = "0";

      const approveBtn = document.createElement("button");
      approveBtn.className = "ok";
      approveBtn.style.flex = "1";
      approveBtn.textContent = approveLabel;
      approveBtn.onclick = () => { area.textContent = ""; resolve(true); };

      const denyBtn = document.createElement("button");
      denyBtn.className = "danger";
      denyBtn.style.flex = "1";
      denyBtn.textContent = "Deny / Stop";
      denyBtn.onclick = () => { area.textContent = ""; resolve(false); };

      row.append(approveBtn, denyBtn);
      gate.append(heading, pre, row);
      area.appendChild(gate);
    });
  }

  function applyConnectedState(tools) {
    connectedTools = tools || [];
    $("dot").classList.add("on");
    $("toolCount").textContent = `${connectedTools.length} tools`;
    setStatus("Connected! Ready to run MCP tools.");
  }

  function applyDisconnectedState(msg) {
    connectedTools = [];
    $("dot").classList.remove("on");
    $("toolCount").textContent = "0 tools";
    setStatus(msg);
  }

  chrome.storage.local.get(["novamcp_token", PICKER_KEY], (res) => {
    if (res.novamcp_token) $("tokenInput").value = res.novamcp_token;
    if (res[PICKER_KEY]) savedEditorSelector = res[PICKER_KEY];
  });
  sendRuntimeMessage({ type: "AUTO_CONNECT" }).then((res) => {
    if (res?.ok) applyConnectedState(res.tools);
  });

  $("connectBtn").onclick = async () => {
    const token = $("tokenInput").value.trim();
    setStatus("Connecting...");
    const res = await sendRuntimeMessage({ type: "CONNECT", token });
    if (res?.ok) applyConnectedState(res.tools);
    else applyDisconnectedState(`Error: ${res?.error || "Bridge unreachable"}`);
  };

  $("pickBtn").onclick = () => {
    if (pickerActive) stopPicker("Picker cancelled.");
    else startPicker();
  };

  $("sendBtn").onclick = async () => {
    const q = $("promptBox").value.trim();
    if (!q) return;
    if (!connectedTools.length) return setStatus("Connect to local bridge first.");
    try {
      $("promptBox").value = "";
      showRedactionBadge(0);
      showNudgeOption(false);
      $("gateArea").textContent = "";

      minAssistantIndex = getAssistantNodes().length;
      const wrapped = buildToolPrompt(q);
      waitingForReply = true;
      setStatus(`Waiting (${activeNonce}) [for new reply...]`);
      await injectAndSend(wrapped);
    } catch (e) {
      waitingForReply = false;
      setStatus(`Inject error: ${e.message}`);
    }
  };

  $("checkBtn").onclick = async () => {
    if (!activeNonce) return setStatus("Send a prompt via novaMCP first.");
    const nodes = getAssistantNodes();
    if (!nodes.length) return setStatus("No assistant reply found yet.");
    const latest = extractNodeText(nodes[nodes.length - 1]);
    lastHandledText = "";
    waitingForReply = true;
    await handleAssistantReply(latest);
  };

  $("stopBtn").onclick = () => {
    waitingForReply = false;
    isProcessing = false;
    showNudgeOption(false);
    $("gateArea").textContent = "";
    setStatus("Stopped waiting.");
  };

  // ---------- Response Handler & Execution Loop ----------
  async function sendResultAndWait(payloadText) {
    minAssistantIndex = getAssistantNodes().length;
    prevSeenText = "";
    stableTicks = 0;
    waitingForReply = true;
    await injectAndSend(payloadText);
  }

  async function handleAssistantReply(text) {
    if (!activeNonce || isProcessing || !text || text === lastHandledText) return;
    isProcessing = true;
    lastHandledText = text;
    showNudgeOption(false);

    try {
      const parsed = extractToolPayload(text, activeNonce);

      if (parsed.status === "NONE") {
        waitingForReply = false;
        const looksLikeRefusal = /unable to access|don't have access|do not have access|cannot access|upload the .*file/i.test(text);
        if (looksLikeRefusal) {
          setStatus("⚠️ Model claimed no tool access — click Retry Bridge below.");
          showNudgeOption(true, true);
        } else {
          setStatus("✅ Done — final response received.");
          if (totalTurns > 0) showNudgeOption(true, false);
        }
        return;
      }

      if (parsed.status === "MALFORMED") {
        parseErrors++;
        if (parseErrors >= 2) {
          waitingForReply = false;
          setStatus("Stopped: model repeated malformed JSON.");
          return;
        }
        setStatus("Malformed tool JSON — sending repair hint...");
        await sendResultAndWait(
          `[NOVAMCP_ERROR | NONCE=${activeNonce}] Invalid JSON syntax. Reply ONLY with valid JSON: {"novamcp_nonce":"${activeNonce}","calls":[{"id":"1","tool":"tool_name","args":{}}]}`
        );
        return;
      }

      parseErrors = 0;
      const calls = parsed.calls;

      if (totalTurns >= HARD_CAP || consecutiveErrors >= 3) {
        waitingForReply = false;
        setStatus(`Paused: safety cap reached (turns=${totalTurns}, errors=${consecutiveErrors}).`);
        return;
      }

      if (autoTurns >= AUTO_BUDGET) {
        const cont = await askHumanDecision(
          `Completed ${AUTO_BUDGET} auto-turns`,
          JSON.stringify(calls, null, 2),
          "Continue +4 Turns"
        );
        if (!cont) {
          waitingForReply = false;
          setStatus("Paused by user at checkpoint.");
          return;
        }
        autoTurns = 0;
      }

      const sig = JSON.stringify(calls.map((c) => [c.tool, c.args || {}]));
      const hasDestructive = calls.some((c) => {
        const meta = connectedTools.find((t) => t.name === c.tool);
        return !meta || meta.annotations?.destructiveHint || /write|delete|exec|send/i.test(c.tool);
      });

      if (!hasDestructive && callHistory.includes(sig)) {
        setStatus("Duplicate call blocked by LoopGuard.");
        await sendResultAndWait(
          `[novaMCP_RESULT | NONCE=${activeNonce}] LoopGuard: You already ran this exact call. Reuse the earlier output or finish answering the user.`
        );
        return;
      }

      if (hasDestructive) {
        setStatus("Waiting for your approval on destructive tool...");
        const approved = await askHumanDecision(
          "Destructive Tool Requires Approval",
          JSON.stringify(calls, null, 2),
          "Approve & Execute"
        );
        if (!approved) {
          setStatus("Action denied by user — notifying model...");
          await sendResultAndWait(
            `[novaMCP_RESULT | NONCE=${activeNonce}] User DENIED this destructive tool call. Explain next options without retrying.`
          );
          return;
        }
        autoTurns = 0;
      }

      setStatus(`⚡ Running ${calls.length} tool(s) locally...`);
      const resp = await sendRuntimeMessage({ type: "CALL_BATCH", calls });
      if (!resp?.ok) throw new Error(resp?.error || "Bridge execution failed");

      const totalRedacted = resp.results.reduce((s, r) => s + (r.redacted_secrets || 0), 0);
      showRedactionBadge(totalRedacted);

      const allErrors = resp.results.every((r) => r.isError);
      consecutiveErrors = allErrors ? consecutiveErrors + 1 : 0;
      totalTurns++;
      autoTurns++;
      if (hasDestructive && !allErrors) callHistory = [];
      else callHistory.push(sig);

      const resultPayload =
        `[novaMCP_RESULT | NONCE=${activeNonce}]\n` +
        `${JSON.stringify(resp.results, null, 2)}\n\n` +
        `NEXT STEP:\n` +
        `- Are ALL parts of the user's task completely finished?\n` +
        `  • NO (you still need to read, inspect, or write anything): Reply ONLY with the next raw JSON bridge request using nonce "${activeNonce}". Do NOT narrate your next step.\n` +
        `  • YES (all steps finished): Reply to the user normally in plain text.`;

      setStatus(`Injecting ${resp.results.length} sanitized result(s)...`);
      await sendResultAndWait(resultPayload);
      setStatus(`Turn ${totalTurns} sent — waiting for reply...`);
    } catch (err) {
      waitingForReply = false;
      setStatus(`Error: ${err.message}`);
    } finally {
      isProcessing = false;
    }
  }

  // ---------- Stream & Settle Poller ----------
  setInterval(() => {
    if (!activeNonce || !waitingForReply || isProcessing) return;

    const nodes = getAssistantNodes();
    const streaming = isStreaming();

    if (nodes.length <= minAssistantIndex) {
      stableTicks = 0;
      setStatus(`Waiting (${activeNonce}) [nodes:${nodes.length}/${minAssistantIndex + 1} stream:${streaming ? "yes" : "no"}]`);
      return;
    }

    const latest = extractNodeText(nodes[nodes.length - 1]);
    if (!latest || latest === lastHandledText) return;

    if (streaming) {
      prevSeenText = latest;
      stableTicks = 0;
      setStatus(`Waiting (${activeNonce}) [nodes:${nodes.length} stream:yes len:${latest.length}]`);
      return;
    }

    if (latest === prevSeenText) {
      stableTicks++;
    } else {
      prevSeenText = latest;
      stableTicks = 1;
    }

    setStatus(`Waiting (${activeNonce}) [nodes:${nodes.length} stream:no len:${latest.length} settle:${stableTicks}/${SETTLE_TARGET}]`);

    if (stableTicks >= SETTLE_TARGET) {
      stableTicks = 0;
      handleAssistantReply(latest);
    }
  }, 400);
})();