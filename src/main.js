// 操控控制台前端逻辑（仅运行于独立 control 窗口，与 muse.ai 完全隔离）。
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const openMuseBtn = document.getElementById("openMuseBtn");
const reloadMuseBtn = document.getElementById("reloadMuseBtn");
const statusPill = document.getElementById("statusPill");
const statusDetail = document.getElementById("statusDetail");
const toggleAgentBtn = document.getElementById("toggleAgentBtn");
const trayResident = document.getElementById("trayResident");
const autostart = document.getElementById("autostart");
const statusFeedback = document.getElementById("statusFeedback");

const relayUrlInput = document.getElementById("relayUrlInput");
const relayKeyInput = document.getElementById("relayKeyInput");
const relayKeyHint = document.getElementById("relayKeyHint");
const saveRelayBtn = document.getElementById("saveRelayBtn");
const saveRelayFeedback = document.getElementById("saveRelayFeedback");

const sessionTokenHint = document.getElementById("sessionTokenHint");
const revealedTokenBox = document.getElementById("revealedTokenBox");
const revealedTokenInput = document.getElementById("revealedTokenInput");
const toggleRevealBtn = document.getElementById("toggleRevealBtn");
const copyTokenBtn = document.getElementById("copyTokenBtn");
const rotateTokenBtn = document.getElementById("rotateTokenBtn");
const confirmRotateBtn = document.getElementById("confirmRotateBtn");
const cancelRotateBtn = document.getElementById("cancelRotateBtn");
const tokenFeedback = document.getElementById("tokenFeedback");

const openAuditLogBtn = document.getElementById("openAuditLogBtn");
const auditLogPath = document.getElementById("auditLogPath");

let tokenRevealed = false;

function formatAgentStatus(status) {
  if (!status) {
    return { text: "操控代理 …", cls: "agent-status" };
  }
  if (status.state !== "running") {
    return { text: "操控代理 ○ 已停用", cls: "agent-status" };
  }
  switch (status.connection_state) {
    case "connected":
      return { text: "操控代理 ● 已连接", cls: "agent-status connected" };
    case "connecting":
      return { text: "操控代理 ◐ 连接中", cls: "agent-status running" };
    case "unconfigured":
      return { text: "操控代理 ○ 未配置中转", cls: "agent-status running" };
    case "auth_error":
      return { text: "操控代理 ● 鉴权失败", cls: "agent-status error" };
    default:
      return { text: "操控代理 ● 未连接", cls: "agent-status running" };
  }
}

function renderAgent(status) {
  if (!status) return;
  const formatted = formatAgentStatus(status);
  statusPill.textContent = formatted.text;
  statusPill.className = formatted.cls;
  statusPill.title = `${status.detail || ""}（令牌 ${status.token_hint || ""}）`;
  statusDetail.textContent = status.detail || "";
  toggleAgentBtn.textContent = status.state === "running" ? "停止操控代理" : "启动操控代理";
}

function setFeedback(el, msg, isErr = false) {
  el.textContent = msg;
  el.className = isErr ? "feedback-text err" : "feedback-text";
}

function applyConfigSummary(cfg) {
  if (!cfg) return;
  relayUrlInput.value = cfg.relay_url || "";
  relayKeyHint.textContent = cfg.relay_key_configured
    ? `当前状态：已配置（尾号 ${cfg.relay_key_hint}），留空保存即保留现有秘钥`
    : "当前状态：尚未设置中转秘钥（RELAY_KEY）";
  sessionTokenHint.textContent = `会话令牌 ${cfg.session_token_hint}`;
  auditLogPath.textContent = cfg.audit_log_path || "";
}

function hideRevealedToken() {
  tokenRevealed = false;
  revealedTokenBox.hidden = true;
  revealedTokenInput.value = "";
  toggleRevealBtn.textContent = "显示完整令牌";
}

function resetRotateConfirm() {
  rotateTokenBtn.hidden = false;
  confirmRotateBtn.hidden = true;
  cancelRotateBtn.hidden = true;
}

async function init() {
  try {
    const [state, cfg] = await Promise.all([
      invoke("get_state"),
      invoke("get_agent_config"),
    ]);
    trayResident.checked = !!state.tray_resident;
    autostart.checked = !!state.autostart;
    renderAgent(state.agent);
    applyConfigSummary(cfg);
  } catch (err) {
    setFeedback(statusFeedback, `初始化读取失败：${err}`, true);
  }
}

openMuseBtn.addEventListener("click", async () => {
  try {
    await invoke("open_muse_window");
  } catch (err) {
    setFeedback(statusFeedback, `打开 Muse 窗口失败：${err}`, true);
  }
});

reloadMuseBtn.addEventListener("click", async () => {
  setFeedback(statusFeedback, "已触发刷新 Muse 页面");
  try {
    await invoke("reload_muse");
  } catch (err) {
    setFeedback(statusFeedback, `刷新失败：${err}`, true);
  }
});

toggleAgentBtn.addEventListener("click", async () => {
  toggleAgentBtn.disabled = true;
  setFeedback(statusFeedback, "");
  try {
    const status = await invoke("toggle_agent");
    renderAgent(status);
  } catch (err) {
    setFeedback(statusFeedback, `切换代理失败：${err}`, true);
  } finally {
    toggleAgentBtn.disabled = false;
  }
});

trayResident.addEventListener("change", async () => {
  const next = trayResident.checked;
  setFeedback(statusFeedback, "");
  try {
    await invoke("set_tray_resident", { enabled: next });
  } catch (err) {
    trayResident.checked = !next;
    setFeedback(statusFeedback, `修改托盘常驻失败：${err}`, true);
  }
});

autostart.addEventListener("change", async () => {
  const next = autostart.checked;
  setFeedback(statusFeedback, "");
  try {
    const actual = await invoke("set_autostart", { enabled: next });
    autostart.checked = !!actual;
  } catch (err) {
    autostart.checked = !next;
    setFeedback(statusFeedback, `修改开机自启失败：${err}`, true);
  }
});

saveRelayBtn.addEventListener("click", async () => {
  saveRelayBtn.disabled = true;
  setFeedback(saveRelayFeedback, "保存并重连中…");
  try {
    const status = await invoke("save_agent_config", {
      relayUrl: relayUrlInput.value.trim(),
      relayKey: relayKeyInput.value.trim() || null,
    });
    relayKeyInput.value = "";
    renderAgent(status);
    const cfg = await invoke("get_agent_config");
    applyConfigSummary(cfg);
    if (tokenRevealed) {
      const creds = await invoke("get_pairing_credentials");
      revealedTokenInput.value = creds.pairing_token;
    }
    setFeedback(saveRelayFeedback, "已保存配置并重连中转");
  } catch (err) {
    setFeedback(saveRelayFeedback, `保存失败：${err}`, true);
  } finally {
    saveRelayBtn.disabled = false;
  }
});

toggleRevealBtn.addEventListener("click", async () => {
  if (tokenRevealed) {
    hideRevealedToken();
    return;
  }
  try {
    const creds = await invoke("get_pairing_credentials");
    revealedTokenInput.value = creds.pairing_token;
    revealedTokenBox.hidden = false;
    tokenRevealed = true;
    toggleRevealBtn.textContent = "隐藏令牌";
    if (!creds.relay_key_configured) {
      setFeedback(tokenFeedback, "提示：尚未填写 RELAY_KEY，上面只显示了会话令牌片段", true);
    } else {
      setFeedback(tokenFeedback, "");
    }
  } catch (err) {
    setFeedback(tokenFeedback, `读取令牌失败：${err}`, true);
  }
});

copyTokenBtn.addEventListener("click", async () => {
  try {
    const creds = await invoke("get_pairing_credentials");
    if (!creds.relay_key_configured) {
      setFeedback(tokenFeedback, "请先填好并保存 RELAY_KEY，再复制完整配对令牌", true);
      return;
    }
    await navigator.clipboard.writeText(creds.pairing_token);
    setFeedback(tokenFeedback, "已复制完整配对令牌到剪贴板");
  } catch (err) {
    setFeedback(tokenFeedback, `复制失败：${err}（可先点击“显示完整令牌”手动复制）`, true);
  }
});

rotateTokenBtn.addEventListener("click", () => {
  rotateTokenBtn.hidden = true;
  confirmRotateBtn.hidden = false;
  cancelRotateBtn.hidden = false;
  setFeedback(tokenFeedback, "点击确认后将生成新令牌并立刻踢掉旧连接");
});

cancelRotateBtn.addEventListener("click", () => {
  resetRotateConfirm();
  setFeedback(tokenFeedback, "");
});

confirmRotateBtn.addEventListener("click", async () => {
  confirmRotateBtn.disabled = true;
  try {
    const cfg = await invoke("rotate_token");
    resetRotateConfirm();
    applyConfigSummary(cfg);
    const s = await invoke("get_state");
    renderAgent(s.agent);
    if (tokenRevealed) {
      const creds = await invoke("get_pairing_credentials");
      revealedTokenInput.value = creds.pairing_token;
    }
    setFeedback(tokenFeedback, "令牌已重置，旧令牌已立即失效并重新连接");
  } catch (err) {
    resetRotateConfirm();
    setFeedback(tokenFeedback, `重置失败：${err}`, true);
  } finally {
    confirmRotateBtn.disabled = false;
  }
});

openAuditLogBtn.addEventListener("click", async () => {
  try {
    await invoke("open_audit_log");
  } catch (err) {
    setFeedback(tokenFeedback, `打开日志文件失败：${err}`, true);
  }
});

listen("agent-status", (e) => renderAgent(e.payload));
listen("tray-resident-changed", (e) => {
  trayResident.checked = !!e.payload;
});
listen("autostart-changed", (e) => {
  autostart.checked = !!e.payload;
});

init();
