(() => {
  const $ = (id) => document.getElementById(id);

  let latestState = null;
  let auditEntries = [];
  let showingDiskAudit = false;
  let connDrawerManuallyToggled = false;
  let renderedApprovalId = null;
  let workspaceDirty = false;
  let lastSyncedWorkspace = "";

  const port = chrome.runtime.connect({ name: "sidepanel" });
  port.onMessage.addListener((msg) => {
    if (msg.type === "STATE_UPDATE") {
      renderState(msg.state);
    }
  });

  function sendMsg(payload) {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(payload, (res) => {
        if (chrome.runtime.lastError) resolve({ ok: false, error: chrome.runtime.lastError.message });
        else resolve(res);
      });
    });
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function makePill(text, cls = "pill-muted") {
    const span = document.createElement("span");
    span.className = `pill ${cls}`;
    span.textContent = text;
    return span;
  }

  function buildDiffLineRow(line) {
    const row = document.createElement("div");
    row.className = `diff-line diff-${line.type}`;

    const oldNo = document.createElement("span");
    oldNo.className = "diff-ln";
    oldNo.textContent = line.old_no ?? "";

    const newNo = document.createElement("span");
    newNo.className = "diff-ln";
    newNo.textContent = line.new_no ?? "";

    const sign = document.createElement("span");
    sign.className = "diff-sign";
    sign.textContent = line.type === "add" ? "+" : line.type === "del" ? "-" : " ";

    const txt = document.createElement("span");
    txt.textContent = line.text || "";

    row.append(oldNo, newNo, sign, txt);
    return row;
  }

  function renderDiffGate(approval, state) {
    const container = $("approvalSection");
    if (!approval) {
      renderedApprovalId = null;
      clearEl(container);
      container.classList.add("hidden");
      return;
    }

    const diffWrap = Boolean(state?.settings?.diffWrap);
    // Avoid clobbering user's typed deny feedback or expanded diff state on unrelated STATE_UPDATEs
    if (renderedApprovalId === approval.approvalId && container.childNodes.length > 0) {
      const existingDiff = container.querySelector(".diff-container");
      if (existingDiff) existingDiff.classList.toggle("diff-wrap", diffWrap);
      const wrapBtn = container.querySelector(".diff-wrap-toggle");
      if (wrapBtn) wrapBtn.textContent = `Line Wrap: ${diffWrap ? "On" : "Off"}`;
      return;
    }

    renderedApprovalId = approval.approvalId;
    clearEl(container);
    container.classList.remove("hidden");

    const hdr = document.createElement("div");
    hdr.className = "row space-between";

    const title = document.createElement("div");
    title.style.cssText = "font-weight:700;color:#fbbf24;font-size:13px;";
    title.textContent = approval.kind === "checkpoint" ? "Checkpoint Pause" : `Approve ${approval.tool}`;
    hdr.appendChild(title);

    const preview = approval.preview || {};
    const statsWrap = document.createElement("div");
    statsWrap.className = "row gap-xs";
    if (approval.batchInfo) {
      statsWrap.appendChild(makePill(`Batch ${approval.batchInfo.index}/${approval.batchInfo.total}`, "pill-warn"));
    }
    if (preview.kind === "diff") {
      statsWrap.appendChild(makePill(preview.action === "create" ? "NEW FILE" : preview.path, "pill-info"));
      statsWrap.appendChild(makePill(`+${preview.additions || 0}`, "pill-ok"));
      statsWrap.appendChild(makePill(`-${preview.deletions || 0}`, "pill-danger"));
    } else if (preview.kind === "file_op") {
      statsWrap.appendChild(makePill((preview.action || "op").toUpperCase(), preview.action === "delete" ? "pill-danger" : "pill-info"));
      if (typeof preview.size_bytes === "number" && !preview.is_dir) {
        statsWrap.appendChild(makePill(`${preview.size_bytes} B`, "pill-muted"));
      }
    }
    if (statsWrap.childNodes.length) {
      hdr.appendChild(statsWrap);
    }
    container.appendChild(hdr);

    if (preview.path && preview.action === "create") {
      const pathLine = document.createElement("div");
      pathLine.className = "hint";
      pathLine.style.margin = "4px 0 0";
      pathLine.textContent = `Creating: ${preview.path}`;
      container.appendChild(pathLine);
    }

    if (approval.kind === "checkpoint") {
      const p = document.createElement("p");
      p.className = "hint";
      p.textContent = approval.message || "Continue automated tool execution?";
      container.appendChild(p);
    }

    const alerts = Array.isArray(preview.alerts) ? preview.alerts : [];
    for (const alertText of alerts) {
      const banner = document.createElement("div");
      banner.className = "banner banner-danger";
      banner.textContent = `⚠️ ${alertText}`;
      container.appendChild(banner);
    }

    if (preview.rehydrated_count > 0 && alerts.length === 0) {
      const note = document.createElement("div");
      note.className = "banner banner-warn";
      note.textContent = `🛡️ ${preview.rehydrated_count} redacted secret placeholder(s) will be restored locally on disk.`;
      container.appendChild(note);
    }

    if (preview.kind === "diff") {
      const toolbar = document.createElement("div");
      toolbar.className = "diff-toolbar";
      const wrapBtn = document.createElement("button");
      wrapBtn.className = "btn btn-muted btn-xs diff-wrap-toggle";
      wrapBtn.textContent = `Line Wrap: ${diffWrap ? "On" : "Off"}`;
      toolbar.appendChild(wrapBtn);
      container.appendChild(toolbar);

      const diffBox = document.createElement("div");
      diffBox.className = `diff-container${diffWrap ? " diff-wrap" : ""}`;
      wrapBtn.onclick = () => {
        const nextWrap = !diffBox.classList.contains("diff-wrap");
        diffBox.classList.toggle("diff-wrap", nextWrap);
        wrapBtn.textContent = `Line Wrap: ${nextWrap ? "On" : "Off"}`;
        sendMsg({ type: "UPDATE_SETTINGS", patch: { diffWrap: nextWrap } });
      };

      const hunks = preview.hunks || [];
      if (!hunks.length) {
        const empty = document.createElement("div");
        empty.style.cssText = "padding:8px;color:#94a3b8;";
        empty.textContent = "No line changes detected.";
        diffBox.appendChild(empty);
      } else {
        hunks.forEach((hunk, hunkIdx) => {
          if (hunkIdx > 0) {
            const prev = hunks[hunkIdx - 1];
            const gap = hunk.old_start - (prev.old_start + prev.old_count);
            if (gap > 0) {
              const gapEl = document.createElement("div");
              gapEl.className = "diff-gap-bar";
              gapEl.textContent = `⋯ ${gap} unchanged line${gap === 1 ? "" : "s"} omitted`;
              diffBox.appendChild(gapEl);
            }
          }

          const hHdr = document.createElement("div");
          hHdr.className = "diff-hunk-hdr";
          hHdr.textContent = `@@ -${hunk.old_start},${hunk.old_count} +${hunk.new_start},${hunk.new_count} @@`;
          diffBox.appendChild(hHdr);

          const hunkLines = hunk.lines || [];
          let i = 0;
          while (i < hunkLines.length) {
            if (hunkLines[i].type !== "ctx") {
              diffBox.appendChild(buildDiffLineRow(hunkLines[i]));
              i++;
              continue;
            }
            let j = i;
            while (j < hunkLines.length && hunkLines[j].type === "ctx") j++;
            const ctxRun = hunkLines.slice(i, j);
            if (ctxRun.length <= 4) {
              for (const ln of ctxRun) diffBox.appendChild(buildDiffLineRow(ln));
            } else {
              for (const ln of ctxRun.slice(0, 2)) diffBox.appendChild(buildDiffLineRow(ln));
              const hidden = ctxRun.slice(2, ctxRun.length - 2);
              const collapseBtn = document.createElement("button");
              collapseBtn.className = "diff-collapse-btn";
              collapseBtn.textContent = `⋯ Show ${hidden.length} unchanged context lines`;
              collapseBtn.onclick = () => {
                const frag = document.createDocumentFragment();
                for (const ln of hidden) frag.appendChild(buildDiffLineRow(ln));
                collapseBtn.replaceWith(frag);
              };
              diffBox.appendChild(collapseBtn);
              for (const ln of ctxRun.slice(ctxRun.length - 2)) diffBox.appendChild(buildDiffLineRow(ln));
            }
            i = j;
          }
        });
      }
      container.appendChild(diffBox);
    } else if (preview.kind === "file_op") {
      const table = document.createElement("div");
      table.className = "args-table";
      if (preview.action === "move") {
        const fromRow = document.createElement("div");
        fromRow.className = "args-row";
        const fromK = document.createElement("div");
        fromK.className = "args-key";
        fromK.textContent = "FROM";
        const fromV = document.createElement("div");
        fromV.className = "args-val";
        fromV.textContent = preview.source || "";
        fromRow.append(fromK, fromV);

        const toRow = document.createElement("div");
        toRow.className = "args-row";
        const toK = document.createElement("div");
        toK.className = "args-key";
        toK.textContent = "TO";
        const toV = document.createElement("div");
        toV.className = "args-val";
        toV.style.color = "#86efac";
        toV.textContent = preview.destination || "";
        toRow.append(toK, toV);

        table.append(fromRow, toRow);
      } else {
        const delRow = document.createElement("div");
        delRow.className = "args-row";
        const delK = document.createElement("div");
        delK.className = "args-key";
        delK.style.color = "#fca5a5";
        delK.textContent = "DELETE FILE";
        const delV = document.createElement("div");
        delV.className = "args-val";
        delV.textContent = preview.path || "";
        delRow.append(delK, delV);
        table.appendChild(delRow);
      }
      container.appendChild(table);
    } else {
      const argsObj = approval.kind === "checkpoint" ? { pending_calls: approval.calls } : (approval.args || {});
      const table = document.createElement("div");
      table.className = "args-table";
      const keys = Object.keys(argsObj);
      if (!keys.length) {
        const emptyRow = document.createElement("div");
        emptyRow.className = "args-row";
        emptyRow.textContent = "(no arguments)";
        table.appendChild(emptyRow);
      } else {
        for (const k of keys) {
          const row = document.createElement("div");
          row.className = "args-row";
          const kEl = document.createElement("div");
          kEl.className = "args-key";
          kEl.textContent = k;
          const vEl = document.createElement("div");
          vEl.className = "args-val";
          const val = argsObj[k];
          vEl.textContent = typeof val === "string" ? val : JSON.stringify(val, null, 2);
          row.append(kEl, vEl);
          table.appendChild(row);
        }
      }
      container.appendChild(table);
    }

    if (approval.batchInfo && approval.batchInfo.remaining > 1) {
      const batchBox = document.createElement("div");
      batchBox.className = "item-box";
      batchBox.style.marginBottom = "8px";
      const batchHdr = document.createElement("div");
      batchHdr.className = "args-key";
      batchHdr.textContent = `QUEUED IN THIS BATCH (${approval.batchInfo.remaining} REMAINING)`;
      const batchList = document.createElement("div");
      batchList.className = "args-val";
      const lines = [...(approval.batchInfo.remainingPreview || [])];
      if (approval.batchInfo.remaining > lines.length) {
        lines.push(`... +${approval.batchInfo.remaining - lines.length} more`);
      }
      batchList.textContent = lines.join("\n");
      batchBox.append(batchHdr, batchList);
      container.appendChild(batchBox);
    }

    let denyInput = null;
    if (approval.kind === "tool") {
      denyInput = document.createElement("input");
      denyInput.id = "denyReasonInput";
      denyInput.type = "text";
      denyInput.style.marginBottom = "6px";
      denyInput.placeholder = "Optional feedback if denying (e.g. Only edit lines 40-55)...";
      container.appendChild(denyInput);
    }

    const btnRow = document.createElement("div");
    btnRow.className = "row gap-xs";

    const approveBtn = document.createElement("button");
    approveBtn.className = "btn btn-ok flex-1";
    const budgetLabel = Number(state?.settings?.autoBudget ?? 4);
    approveBtn.textContent = approval.kind === "checkpoint" ? `Continue +${budgetLabel} Turns` : "Approve Once";
    approveBtn.onclick = () => sendMsg({ type: "RESOLVE_APPROVAL", approvalId: approval.approvalId, decision: "approve_once" });
    btnRow.appendChild(approveBtn);

    if (approval.kind === "tool" && approval.batchInfo && approval.batchInfo.remaining > 1) {
      const approveAllBtn = document.createElement("button");
      approveAllBtn.className = "btn btn-warn";
      approveAllBtn.textContent = `Approve All (${approval.batchInfo.remaining})`;
      approveAllBtn.disabled = Boolean(approval.forceAsk);
      if (approval.forceAsk) {
        approveAllBtn.title = "Disabled because this action triggered a security alert.";
      }
      approveAllBtn.onclick = () => sendMsg({ type: "RESOLVE_APPROVAL", approvalId: approval.approvalId, decision: "approve_batch" });
      btnRow.appendChild(approveAllBtn);
    }

    if (approval.kind === "tool") {
      const allowChatBtn = document.createElement("button");
      allowChatBtn.className = "btn btn-primary";
      allowChatBtn.textContent = "Allow This Chat";
      allowChatBtn.disabled = Boolean(approval.forceAsk);
      if (approval.forceAsk) {
        allowChatBtn.title = "Disabled because this action triggered a security alert or requires explicit review.";
      }
      allowChatBtn.onclick = () => sendMsg({ type: "RESOLVE_APPROVAL", approvalId: approval.approvalId, decision: "allow_chat" });
      btnRow.appendChild(allowChatBtn);
    }

    const denyBtn = document.createElement("button");
    denyBtn.className = "btn btn-danger";
    denyBtn.textContent = "Deny";
    denyBtn.onclick = () =>
      sendMsg({
        type: "RESOLVE_APPROVAL",
        approvalId: approval.approvalId,
        decision: "deny",
        reason: denyInput ? denyInput.value.trim() : "",
      });
    btnRow.appendChild(denyBtn);

    container.appendChild(btnRow);
  }

  function renderServers(servers) {
    const el = $("serversList");
    clearEl(el);
    if (!servers || !servers.length) {
      const p = document.createElement("div");
      p.className = "hint";
      p.textContent = "Connect to the bridge to inspect MCP servers.";
      el.appendChild(p);
      return;
    }

    for (const srv of servers) {
      const box = document.createElement("div");
      box.className = "item-box";

      const top = document.createElement("div");
      top.className = "row space-between";

      const left = document.createElement("div");
      left.className = "row gap-xs";
      const nameSpan = document.createElement("strong");
      nameSpan.textContent = srv.name;
      left.appendChild(nameSpan);
      left.appendChild(makePill(srv.transport || "stdio", "pill-muted"));
      left.appendChild(makePill(srv.category || "Other", "pill-info"));

      const statusCls =
        srv.status === "connected" ? "pill-ok" : srv.status === "error" ? "pill-danger" : "pill-muted";
      const statusText = srv.status === "connected" ? `${srv.toolCount || 0} tools` : srv.status;
      top.append(left, makePill(statusText, statusCls));
      box.appendChild(top);

      if (srv.error) {
        const errEl = document.createElement("div");
        errEl.className = "hint";
        errEl.style.cssText = "color:#fca5a5;margin:4px 0 0;";
        errEl.textContent = srv.error;
        box.appendChild(errEl);
      }
      el.appendChild(box);
    }
  }

  function renderTools(state) {
    const allTools = state.bridge?.tools || [];
    const effectiveSet = new Set(state.effectiveToolNames || []);
    const activePreset = state.settings?.activePreset || "All";

    document.querySelectorAll(".preset-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.preset === activePreset);
    });

    const schemaChars = (state.effectiveTools || []).reduce((sum, t) => {
      const props = Object.keys(t.inputSchema?.properties || {}).join(", ");
      return sum + t.name.length + props.length + (t.description || "").length + 24;
    }, 0);
    $("contextFootprint").textContent = `${effectiveSet.size} / ${allTools.length} tools (~${Math.ceil(schemaChars / 4)} tok)`;

    const container = $("toolsList");
    clearEl(container);
    if (!allTools.length) {
      const empty = document.createElement("div");
      empty.className = "hint";
      empty.textContent = "No tools loaded yet.";
      container.appendChild(empty);
      return;
    }

    const grouped = new Map();
    for (const tool of allTools) {
      const srv = tool.server || "other";
      if (!grouped.has(srv)) grouped.set(srv, []);
      grouped.get(srv).push(tool);
    }

    for (const [srvName, tools] of grouped.entries()) {
      const group = document.createElement("div");
      group.className = "server-group";

      const hdr = document.createElement("div");
      hdr.className = "row space-between";
      hdr.style.marginBottom = "4px";

      const srvCheckLabel = document.createElement("label");
      srvCheckLabel.className = "checkbox-row";
      srvCheckLabel.style.cssText = "font-weight:700;color:#f8fafc;";
      const srvCheck = document.createElement("input");
      srvCheck.type = "checkbox";
      const enabledCount = tools.filter((t) => effectiveSet.has(t.name)).length;
      srvCheck.checked = enabledCount === tools.length;
      srvCheck.indeterminate = enabledCount > 0 && enabledCount < tools.length;
      srvCheck.onchange = async () => {
        const nextOverrides = {};
        for (const t of allTools) {
          nextOverrides[t.name] = effectiveSet.has(t.name);
        }
        for (const t of tools) {
          nextOverrides[t.name] = srvCheck.checked;
        }
        await sendMsg({
          type: "UPDATE_SETTINGS",
          patch: { activePreset: "Custom", toolOverrides: nextOverrides },
        });
      };
      const srvText = document.createElement("span");
      srvText.textContent = `${srvName} (${enabledCount}/${tools.length})`;
      srvCheckLabel.append(srvCheck, srvText);
      hdr.appendChild(srvCheckLabel);
      group.appendChild(hdr);

      for (const tool of tools) {
        const row = document.createElement("div");
        row.className = "tool-row";

        const label = document.createElement("label");
        label.className = "checkbox-row flex-1";
        label.title = tool.description || "";

        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = effectiveSet.has(tool.name);
        cb.onchange = async () => {
          const nextOverrides = {};
          for (const t of allTools) {
            nextOverrides[t.name] = effectiveSet.has(t.name);
          }
          nextOverrides[tool.name] = cb.checked;
          await sendMsg({
            type: "UPDATE_SETTINGS",
            patch: { activePreset: "Custom", toolOverrides: nextOverrides },
          });
        };

        const nameEl = document.createElement("span");
        nameEl.className = "tool-name";
        nameEl.textContent = tool.name;
        label.append(cb, nameEl);

        const isWrite = Boolean(tool.annotations?.destructiveHint || !tool.annotations?.readOnlyHint);
        row.append(label, makePill(isWrite ? "WRITE" : "READ", isWrite ? "pill-warn" : "pill-ok"));
        group.appendChild(row);
      }

      container.appendChild(group);
    }
  }

  function renderPermissions(state) {
    const globalMode = state.settings?.globalMode || "ask_writes";
    document.querySelectorAll("#globalPolicyBar .seg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.mode === globalMode);
    });

    if (document.activeElement !== $("autoBudgetInput")) {
      $("autoBudgetInput").value = String(state.settings?.autoBudget ?? 4);
    }
    if (document.activeElement !== $("hardCapInput")) {
      $("hardCapInput").value = String(state.settings?.hardCap ?? 15);
    }

    const container = $("toolRulesList");
    clearEl(container);
    const allTools = state.bridge?.tools || [];
    if (!allTools.length) {
      const p = document.createElement("div");
      p.className = "hint";
      p.textContent = "Connect to configure per-tool rules.";
      container.appendChild(p);
      return;
    }

    const rules = state.settings?.toolRules || {};
    const chatGrants = state.sessionChatGrants || {};

    for (const tool of allTools) {
      const row = document.createElement("div");
      row.className = "item-box row space-between gap-xs";

      const left = document.createElement("div");
      left.className = "flex-1";
      const nameEl = document.createElement("div");
      nameEl.className = "tool-name";
      nameEl.textContent = tool.name;
      left.appendChild(nameEl);

      if (chatGrants[tool.name]) {
        const badge = makePill("Granted this chat", "pill-info");
        badge.style.marginTop = "3px";
        left.appendChild(badge);
      }

      const sel = document.createElement("select");
      sel.className = "compact-select";
      const currentVal = rules[tool.name] || "default";
      const options = [
        ["default", "Default"],
        ["always_ask", "Always Ask"],
        ["allow_chat", "Allow Chat"],
        ["deny", "Deny"],
      ];
      for (const [val, label] of options) {
        const opt = document.createElement("option");
        opt.value = val;
        opt.textContent = label;
        opt.selected = val === currentVal;
        sel.appendChild(opt);
      }
      sel.onchange = async () => {
        const nextRules = { ...(state.settings?.toolRules || {}), [tool.name]: sel.value };
        if (sel.value === "default") delete nextRules[tool.name];
        await sendMsg({ type: "UPDATE_SETTINGS", patch: { toolRules: nextRules } });
      };

      row.append(left, sel);
      container.appendChild(row);
    }
  }

  function renderActivity(state) {
    const container = $("activityList");
    clearEl(container);
    const items = showingDiskAudit ? auditEntries : (state.executionLog || []);

    if (!items.length) {
      const p = document.createElement("div");
      p.className = "hint";
      p.textContent = showingDiskAudit
        ? "No entries recorded in audit.jsonl yet."
        : "No tool calls executed in this browser session yet.";
      container.appendChild(p);
      return;
    }

    for (const item of items) {
      const box = document.createElement("div");
      box.className = "item-box";

      const top = document.createElement("div");
      top.className = "row space-between gap-xs";
      const nameEl = document.createElement("span");
      nameEl.className = "tool-name";
      nameEl.textContent = item.tool || item.event || "event";

      const badges = document.createElement("div");
      badges.className = "row gap-xs";
      const approvalText = item.approval || "auto";
      const approvalCls =
        approvalText.includes("denied") || approvalText === "blocked" || item.is_error || item.status === "error"
          ? "pill-danger"
          : approvalText.includes("approved")
            ? "pill-ok"
            : "pill-muted";
      badges.appendChild(makePill(approvalText, approvalCls));

      const redCount = item.redacted ?? item.redacted_count ?? 0;
      if (redCount > 0) badges.appendChild(makePill(`🛡️ ${redCount} masked`, "pill-ok"));
      const rehyCount = item.rehydrated ?? item.rehydrated_count ?? 0;
      if (rehyCount > 0) badges.appendChild(makePill(`↩️ ${rehyCount} restored`, "pill-info"));
      if (item.truncated) badges.appendChild(makePill("TRUNCATED", "pill-warn"));

      top.append(nameEl, badges);
      box.appendChild(top);

      if (item.detail || item.workspace) {
        const sub = document.createElement("div");
        sub.className = "hint";
        sub.style.margin = "3px 0 0";
        const ts = item.timestamp ? new Date(item.timestamp).toLocaleTimeString() : "";
        sub.textContent = [ts, item.detail || "", item.duration_ms ? `${item.duration_ms}ms` : ""]
          .filter(Boolean)
          .join(" · ");
        box.appendChild(sub);
      }

      if (Array.isArray(item.alerts) && item.alerts.length) {
        for (const a of item.alerts) {
          const warn = document.createElement("div");
          warn.className = "banner banner-danger";
          warn.textContent = `⚠️ ${a}`;
          box.appendChild(warn);
        }
      }

      container.appendChild(box);
    }
  }

  function renderState(state) {
    latestState = state;
    const { bridge, settings, extensionId, tabs, pendingApproval } = state;

    $("connDot").classList.toggle("on", Boolean(bridge.connected));
    $("verBadge").textContent = `v${bridge.version || "0.4.0"}`;
    $("modePill").textContent = settings.transportMode || "native";
    $("extIdCode").textContent = extensionId || "--";
    $("installCmdPreview").textContent = `python bridge/install_native_host.py --extension-id ${extensionId || "<EXTENSION_ID>"}`;

    const isWs = settings.transportMode === "websocket";
    $("modeNativeBtn").classList.toggle("active", !isWs);
    $("modeWsBtn").classList.toggle("active", isWs);
    $("nativeSetupPane").classList.toggle("hidden", isWs);
    $("wsSetupPane").classList.toggle("hidden", !isWs);

    if ($("wsUrlInput").value !== (settings.wsUrl || "")) {
      $("wsUrlInput").value = settings.wsUrl || "ws://127.0.0.1:8765/ws";
    }
    if (document.activeElement !== $("wsTokenInput") && settings.wsToken) {
      $("wsTokenInput").value = settings.wsToken;
    }

    if (!connDrawerManuallyToggled) {
      $("connDrawer").classList.toggle("hidden", Boolean(bridge.connected));
    }

    const errBanner = $("connErrorBanner");
    if (!bridge.connected && bridge.error) {
      errBanner.textContent = bridge.error;
      errBanner.classList.remove("hidden");
    } else {
      errBanner.classList.add("hidden");
    }

    // Workspace (preserve unsaved user edits in workspaceInput across background updates)
    const serverWs = bridge.workspace || "";
    if (serverWs !== lastSyncedWorkspace) {
      lastSyncedWorkspace = serverWs;
      workspaceDirty = false;
    }
    if (!workspaceDirty && document.activeElement !== $("workspaceInput")) {
      $("workspaceInput").value = serverWs;
    }
    $("ignoreBadge").textContent = bridge.hasMcpignore ? "🛡️ .mcpignore active" : "default ignores";
    $("ignoreBadge").className = `pill ${bridge.hasMcpignore ? "pill-ok" : "pill-muted"}`;

    const recentsEl = $("recentWorkspaces");
    clearEl(recentsEl);
    for (const wsPath of settings.recentWorkspaces || []) {
      if (wsPath === bridge.workspace) continue;
      const chip = document.createElement("button");
      chip.className = "chip";
      const base = wsPath.split(/[/\\]/).filter(Boolean).pop() || wsPath;
      chip.textContent = base;
      chip.title = wsPath;
      chip.onclick = async () => {
        workspaceDirty = false;
        $("loopStatus").textContent = `Switching workspace to ${wsPath}...`;
        const res = await sendMsg({ type: "SWITCH_WORKSPACE", path: wsPath });
        if (!res?.ok) $("loopStatus").textContent = `Switch error: ${res?.error}`;
      };
      recentsEl.appendChild(chip);
    }

    // Chat tabs, active session badge & nudge
    $("slashToggle").checked = settings.slashCommandEnabled !== false;
    $("snapshotToggle").checked = settings.includeWorkspaceSnapshot !== false;
    $("autoContinueToggle").checked = settings.autoContinueSession !== false;

    if (tabs && tabs.length) {
      const activeTab = tabs[tabs.length - 1];
      const tabLabel = activeTab.adapterId ? `${activeTab.host} (${activeTab.adapterId})` : (activeTab.host || "Connected tab");
      $("tabBadge").textContent = tabLabel;
      $("tabBadge").className = "pill pill-ok";
      $("loopStatus").textContent = activeTab.statusText || "Ready.";

      if (activeTab.activeNonce) {
        $("sessionBadge").textContent = `Session: ${activeTab.activeNonce}`;
        $("sessionBadge").classList.remove("hidden");
        $("endSessionBtn").classList.remove("hidden");
      } else {
        $("sessionBadge").classList.add("hidden");
        $("endSessionBtn").classList.add("hidden");
      }

      const nudgeArea = $("nudgeContainer");
      clearEl(nudgeArea);
      if (activeTab.nudge) {
        const mode = activeTab.nudge.mode || (activeTab.nudge.isRefusal ? "refusal" : "continue");
        const btn = document.createElement("button");
        btn.className = `btn ${mode === "refusal" || mode === "inspect" ? "btn-warn" : "btn-muted"} mt-xs`;
        btn.style.width = "100%";
        if (mode === "refusal") {
          btn.textContent = "⚠️ Model refused tools? Clarify Bridge & Retry";
        } else if (mode === "inspect") {
          btn.textContent = "🔍 Model replied without calling tools? Force Workspace Inspection";
        } else {
          btn.textContent = "Paused mid-task? Continue Next Tool Step";
        }
        btn.onclick = () =>
          sendMsg({
            type: "FORWARD_TO_TAB",
            tabId: activeTab.tabId,
            payload: { type: "SEND_NUDGE", mode },
          });
        nudgeArea.appendChild(btn);
      }
    } else {
      $("tabBadge").textContent = "Open Web Chat";
      $("tabBadge").className = "pill pill-muted";
      $("sessionBadge").classList.add("hidden");
      $("endSessionBtn").classList.add("hidden");
      clearEl($("nudgeContainer"));
    }

    renderDiffGate(pendingApproval, state);
    renderServers(bridge.servers);
    renderTools(state);
    renderPermissions(state);
    renderActivity(state);
  }

  // Event Listeners
  $("toggleConnBtn").onclick = () => {
    connDrawerManuallyToggled = true;
    $("connDrawer").classList.toggle("hidden");
  };

  $("reconnectBtn").onclick = async () => {
    $("loopStatus").textContent = "Connecting to bridge...";
    const res = await sendMsg({ type: "CONNECT" });
    if (res?.ok) {
      connDrawerManuallyToggled = false;
      $("loopStatus").textContent = "Connected to novaMCP bridge.";
    } else {
      $("loopStatus").textContent = `Connect failed: ${res?.error}`;
    }
  };

  $("modeNativeBtn").onclick = () => sendMsg({ type: "UPDATE_SETTINGS", patch: { transportMode: "native" } });
  $("modeWsBtn").onclick = () => sendMsg({ type: "UPDATE_SETTINGS", patch: { transportMode: "websocket" } });

  $("copyCmdBtn").onclick = async () => {
    const text = $("installCmdPreview").textContent;
    await navigator.clipboard.writeText(text);
    $("copyCmdBtn").textContent = "Copied!";
    setTimeout(() => { $("copyCmdBtn").textContent = "Copy Install Cmd"; }, 1400);
  };

  $("connectNativeBtn").onclick = async () => {
    const res = await sendMsg({ type: "CONNECT", patchSettings: { transportMode: "native" } });
    if (res?.ok) connDrawerManuallyToggled = false;
  };

  $("connectWsBtn").onclick = async () => {
    const res = await sendMsg({
      type: "CONNECT",
      patchSettings: {
        transportMode: "websocket",
        wsUrl: $("wsUrlInput").value.trim() || "ws://127.0.0.1:8765/ws",
        wsToken: $("wsTokenInput").value.trim(),
      },
    });
    if (res?.ok) connDrawerManuallyToggled = false;
  };

  $("disconnectBtn").onclick = () => sendMsg({ type: "DISCONNECT" });
  $("disconnectWsBtn").onclick = () => sendMsg({ type: "DISCONNECT" });

  $("workspaceInput").oninput = () => {
    workspaceDirty = true;
  };
  $("workspaceInput").onkeydown = (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      $("switchWorkspaceBtn").click();
    }
  };

  $("switchWorkspaceBtn").onclick = async () => {
    const path = $("workspaceInput").value.trim();
    if (!path) return;
    workspaceDirty = false;
    $("loopStatus").textContent = `Switching workspace to ${path}...`;
    const res = await sendMsg({ type: "SWITCH_WORKSPACE", path });
    if (!res?.ok) $("loopStatus").textContent = `Workspace switch error: ${res?.error}`;
    else $("loopStatus").textContent = `Switched workspace to ${res.state?.bridge?.workspace}`;
  };

  $("reloadServersBtn").onclick = async () => {
    $("loopStatus").textContent = "Reloading servers.json...";
    const res = await sendMsg({ type: "RELOAD_SERVERS" });
    if (!res?.ok) $("loopStatus").textContent = `Reload error: ${res?.error}`;
    else $("loopStatus").textContent = "MCP servers reloaded.";
  };

  $("sendPromptBtn").onclick = async () => {
    const prompt = $("promptInput").value.trim();
    if (!prompt) return;
    const res = await sendMsg({ type: "FORWARD_TO_TAB", payload: { type: "START_PROMPT", prompt } });
    if (res?.ok) {
      $("promptInput").value = "";
    } else {
      $("loopStatus").textContent = res?.error || "Could not send prompt to chat tab.";
    }
  };

  $("reinjectBtn").onclick = async () => {
    $("loopStatus").textContent = "Re-injecting tool rules into active chat...";
    const res = await sendMsg({ type: "FORWARD_TO_TAB", payload: { type: "REINJECT_RULES" } });
    if (!res?.ok) $("loopStatus").textContent = res?.error || "Open a supported web chat tab first.";
  };

  $("pickBtn").onclick = async () => {
    const res = await sendMsg({ type: "FORWARD_TO_TAB", payload: { type: "TOGGLE_PICKER" } });
    if (!res?.ok) $("loopStatus").textContent = res?.error || "Open ChatGPT or Gemini tab first.";
  };

  $("checkBtn").onclick = () => sendMsg({ type: "FORWARD_TO_TAB", payload: { type: "CHECK_LATEST" } });
  $("stopBtn").onclick = () => sendMsg({ type: "FORWARD_TO_TAB", payload: { type: "STOP_LOOP" } });
  $("endSessionBtn").onclick = () => sendMsg({ type: "FORWARD_TO_TAB", payload: { type: "END_SESSION" } });

  $("slashToggle").onchange = () =>
    sendMsg({ type: "UPDATE_SETTINGS", patch: { slashCommandEnabled: $("slashToggle").checked } });
  $("snapshotToggle").onchange = () =>
    sendMsg({ type: "UPDATE_SETTINGS", patch: { includeWorkspaceSnapshot: $("snapshotToggle").checked } });
  $("autoContinueToggle").onchange = () =>
    sendMsg({ type: "UPDATE_SETTINGS", patch: { autoContinueSession: $("autoContinueToggle").checked } });

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.onclick = () => {
      const target = btn.dataset.tab;
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
      document.querySelectorAll(".tab-pane").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${target}`));
    };
  });

  document.querySelectorAll(".preset-btn").forEach((btn) => {
    btn.onclick = () => {
      const preset = btn.dataset.preset;
      sendMsg({ type: "UPDATE_SETTINGS", patch: { activePreset: preset, toolOverrides: {} } });
    };
  });

  document.querySelectorAll("#globalPolicyBar .seg-btn").forEach((btn) => {
    btn.onclick = () => sendMsg({ type: "UPDATE_SETTINGS", patch: { globalMode: btn.dataset.mode } });
  });

  $("autoBudgetInput").onchange = () => {
    const val = Math.max(0, Math.min(50, parseInt($("autoBudgetInput").value, 10) || 0));
    $("autoBudgetInput").value = String(val);
    sendMsg({ type: "UPDATE_SETTINGS", patch: { autoBudget: val } });
  };
  $("hardCapInput").onchange = () => {
    const val = Math.max(1, Math.min(100, parseInt($("hardCapInput").value, 10) || 15));
    $("hardCapInput").value = String(val);
    sendMsg({ type: "UPDATE_SETTINGS", patch: { hardCap: val } });
  };

  $("resetGrantsBtn").onclick = () => sendMsg({ type: "RESET_CHAT_GRANTS" });

  $("loadAuditBtn").onclick = async () => {
    showingDiskAudit = !showingDiskAudit;
    if (showingDiskAudit) {
      $("loadAuditBtn").textContent = "Show Session Log";
      const res = await sendMsg({ type: "FETCH_AUDIT", limit: 100 });
      if (res?.ok) {
        auditEntries = (res.entries || []).slice().reverse();
      }
    } else {
      $("loadAuditBtn").textContent = "Load audit.jsonl";
    }
    if (latestState) renderActivity(latestState);
  };

  // Trigger initial state + auto-connect on Side Panel open
  sendMsg({ type: "GET_STATE" }).then((res) => {
    if (res?.ok && res.state) {
      renderState(res.state);
      if (!res.state.bridge?.connected) {
        sendMsg({ type: "AUTO_CONNECT" });
      }
    }
  });
})();

