/* Allotrope Windows client — UI logic.
 * Inspired by the Android client: minimal dark single-screen VPN switch,
 * full-screen setup sheet and bottom server picker.
 */
(function () {
  "use strict";

  const TAURI = window.__TAURI__ || null;
  const IS_TAURI = !!TAURI;
  const AUTO = "__auto__";
  const PROTOCOL_LABELS = ["Авто", "TLS", "Media"];
  const SUB_INTERVAL_LABELS = ["15 мин", "1 ч", "3 ч"];

  const ls = {
    get(key, fallback) {
      try {
        const value = window.localStorage.getItem(key);
        return value === null ? fallback : value;
      } catch (_) {
        return fallback;
      }
    },
    set(key, value) {
      try { window.localStorage.setItem(key, String(value)); } catch (_) {}
    },
    remove(key) {
      try { window.localStorage.removeItem(key); } catch (_) {}
    },
  };

  function defaultMeta() {
    return {
      user: "",
      quota: -1,
      used: -1,
      expires: -1,
      activeLeases: 0,
      maxDevices: 0,
      status: "",
      error: "",
      last: 0,
    };
  }

  function loadMeta() {
    try {
      const parsed = JSON.parse(ls.get("subMeta", "{}"));
      return Object.assign(defaultMeta(), parsed || {});
    } catch (_) {
      return defaultMeta();
    }
  }

  function normalizeInterval(value) {
    return value === 60 || value === 180 ? value : 15;
  }

  function isAutoSelection(value) {
    return !value || value === AUTO || String(value).toLowerCase() === "auto";
  }

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function errText(error) {
    if (!error) return "";
    if (typeof error === "string") return error;
    if (error.message) return String(error.message);
    try { return JSON.stringify(error); } catch (_) { return String(error); }
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " Б";
    const units = ["КБ", "МБ", "ГБ", "ТБ"];
    let value = bytes;
    let index = -1;
    do {
      value /= 1024;
      index++;
    } while (value >= 1024 && index < units.length - 1);
    const rounded = Math.round(value);
    if (Math.abs(value - rounded) < 0.05) return `${rounded} ${units[index]}`;
    return `${value.toFixed(1)} ${units[index]}`;
  }

  function formatExpiry(seconds) {
    const date = new Date(seconds * 1000);
    const dd = String(date.getDate()).padStart(2, "0");
    const mm = String(date.getMonth() + 1).padStart(2, "0");
    return `${dd}.${mm}.${date.getFullYear()}`;
  }

  function formatDateTime(seconds) {
    const date = new Date(seconds * 1000);
    const dd = String(date.getDate()).padStart(2, "0");
    const mm = String(date.getMonth() + 1).padStart(2, "0");
    const hh = String(date.getHours()).padStart(2, "0");
    const min = String(date.getMinutes()).padStart(2, "0");
    return `${dd}.${mm} ${hh}:${min}`;
  }

  function subStatusLabel(status) {
    if (status === "disabled") return "выключена";
    if (status === "expired") return "истекла";
    if (status === "quota_exceeded") return "лимит исчерпан";
    if (status === "unavailable") return "нет серверов";
    return status || "";
  }

  const els = {
    mainScreen: document.getElementById("mainScreen"),
    setupScreen: document.getElementById("setupScreen"),
    serverBtn: document.getElementById("serverBtn"),
    serverLabel: document.getElementById("serverLabel"),
    toggle: document.getElementById("toggle"),
    statusText: document.getElementById("statusText"),
    pingBtn: document.getElementById("pingBtn"),
    infoView: document.getElementById("infoView"),
    errorView: document.getElementById("errorView"),
    settingsBtn: document.getElementById("settingsBtn"),
    keyInput: document.getElementById("keyInput"),
    pasteBtn: document.getElementById("pasteBtn"),
    protocolRow: document.getElementById("protocolRow"),
    subIntervalRow: document.getElementById("subIntervalRow"),
    subStatusView: document.getElementById("subStatusView"),
    customSection: document.getElementById("customSection"),
    setupError: document.getElementById("setupError"),
    cancelBtn: document.getElementById("cancelBtn"),
    saveBtn: document.getElementById("saveBtn"),
    sheetRoot: document.getElementById("sheetRoot"),
    sheetBackdrop: document.getElementById("sheetBackdrop"),
    sheetTitle: document.getElementById("sheetTitle"),
    refreshSubBtn: document.getElementById("refreshSubBtn"),
    pingAllBtn: document.getElementById("pingAllBtn"),
    serverRows: document.getElementById("serverRows"),
    toast: document.getElementById("toast"),
    minBtn: document.getElementById("minBtn"),
    closeBtn: document.getElementById("closeBtn"),
  };

  const S = {
    key: ls.get("subscriptionKey", ""),
    carrierChoice: ls.get("carrierChoice", ""),
    draftCarrier: "",
    serverSelection: ls.get("serverSelection", AUTO) || AUTO,
    subscriptionUrl: ls.get("subscriptionUrl", ""),
    subIntervalMinutes: normalizeInterval(parseInt(ls.get("subIntervalMinutes", ls.get("subIntervalHours", "15")), 10)),
    deviceName: ls.get("deviceName", ""),
    meta: loadMeta(),
    servers: [],
    pings: {},
    profileName: "",
    pingAllPending: false,
    subRefreshing: false,
    status: {
      state: "disconnected",
      carrier: "",
      handshake_ms: null,
      rtt_ms: null,
      server: "",
      ping_pending: false,
      uptime_secs: 0,
      message: "",
    },
    helperInstalled: false,
    helperVersion: "",
    appVersion: "",
    busy: false,
    installing: false,
    errorText: "",
    setupEditing: false,
    sheetOpen: false,
    sheetRows: [],
    catalogLoading: false,
    lastCatalogAttempt: 0,
    lastSubAttempt: 0,
    showUser: ls.get("showUser", "0") === "1",
    showQuota: ls.get("showQuota", "0") === "1",
    showExpires: ls.get("showExpires", "0") === "1",
    refreshing: false,
    toastTimer: null,
    demoMode: false,
  };

  // ------------------------------------------------------------------
  // Mock backend for browser preview (non-Tauri environments only)
  // ------------------------------------------------------------------

  const mock = {
    status: {
      state: "disconnected",
      carrier: "",
      handshake_ms: null,
      rtt_ms: null,
      server: "",
      ping_pending: false,
      uptime_secs: 0,
      message: "",
    },
    servers: [
      { name: "Финляндия", host: "fi.example.com" },
      { name: "Швеция AI", host: "se.example.com" },
      { name: "Польша AI", host: "pl.example.com" },
    ],
    meta: {
      user: "demo",
      quota: 107374182400,
      expires: Math.floor(Date.now() / 1000) + 40 * 86400,
      maxDevices: 5,
    },
    key: "ATP1-DEMO-DEMO-DEMO",
    timer: null,
    pingTimer: null,
    pings: [],
    pingPending: false,
  };

  async function mockInvoke(cmd, args) {
    await sleep(20);
    if (cmd === "hostname") return "DESKTOP-DEMO";
    if (cmd === "app_version") return "0.12.0";
    if (cmd === "install_helper") return null;
    if (cmd === "read_clipboard") return mock.key;
    if (cmd === "helper_call") return mockHelper(args.request);
    return null;
  }

  async function mockHelper(request) {
    await sleep(45);
    const cmd = request.cmd;
    const base = () => {
      const out = {
        ok: true,
        version: "0.12.0",
        name: "Allotrope",
        user: mock.meta.user,
        quota_bytes: mock.meta.quota,
        expires_at: mock.meta.expires,
        max_devices: mock.meta.maxDevices,
        status: Object.assign({}, mock.status),
      };
      if (mock.pings.length) {
        out.pings = mock.pings.map((p) => Object.assign({}, p));
        out.ping_pending = mock.pingPending;
      }
      return out;
    };
    if (cmd === "status") return base();
    if (cmd === "describe") {
      if (!String(request.key || "").startsWith("ATP1-")) {
        return Object.assign(base(), { ok: false, error: "Некорректный ключ подписки" });
      }
      return Object.assign(base(), { servers: mock.servers.slice() });
    }
    if (cmd === "fetch_subscription") {
      return Object.assign(base(), {
        key: mock.key,
        user: "demo",
        quota_bytes: mock.meta.quota,
        used_bytes: 1824522240,
        expires_at: mock.meta.expires,
        max_devices: mock.meta.maxDevices,
        active_leases: 1,
        sub_status: "active",
        servers: mock.servers.slice(),
      });
    }
    if (cmd === "ping_servers") {
      if (mock.pingTimer) clearTimeout(mock.pingTimer);
      mock.pings = mock.servers.map((srv) => ({
        name: srv.name,
        host: srv.host,
        rtt_ms: null,
        error: null,
      }));
      mock.pingPending = true;
      mock.pingTimer = setTimeout(() => {
        mock.pings.forEach((p, i) => {
          p.rtt_ms = [41, 67, 112][i % 3];
        });
        mock.pingPending = false;
      }, 900);
      return Object.assign(base(), { servers: mock.servers.slice() });
    }
    if (cmd === "request_ping") {
      if (mock.status.state === "connected" && !mock.status.ping_pending) {
        mock.status = Object.assign({}, mock.status, { ping_pending: true });
        setTimeout(() => {
          if (mock.status.state !== "connected") return;
          mock.status = Object.assign({}, mock.status, { ping_pending: false, rtt_ms: 37 });
        }, 420);
      }
      return base();
    }
    if (cmd === "connect") {
      if (mock.timer) clearTimeout(mock.timer);
      const carrier = request.carrier || "tls";
      mock.status = {
        state: "connecting",
        carrier,
        handshake_ms: null,
        rtt_ms: null,
        server: "",
        ping_pending: false,
        uptime_secs: 0,
        message: request.server && request.server !== AUTO && request.server !== "auto" ? "" : "Выбор сервера…",
      };
      const target = request.server && request.server !== AUTO && request.server !== "auto"
        ? request.server
        : "Финляндия";
      mock.timer = setTimeout(() => {
        if (mock.status.state !== "connecting") return;
        mock.status = {
          state: "connected",
          carrier,
          handshake_ms: 84,
          rtt_ms: null,
          server: target,
          ping_pending: false,
          uptime_secs: 1,
          message: "",
        };
      }, 650);
      return base();
    }
    if (cmd === "disconnect") {
      if (mock.timer) clearTimeout(mock.timer);
      if (mock.pingTimer) clearTimeout(mock.pingTimer);
      mock.pingPending = false;
      mock.status = {
        state: "disconnected",
        carrier: "",
        handshake_ms: null,
        rtt_ms: null,
        server: "",
        ping_pending: false,
        uptime_secs: 0,
        message: "",
      };
      return base();
    }
    return Object.assign(base(), { ok: false, error: "unknown command" });
  }

  // ------------------------------------------------------------------
  // Tauri bridge
  // ------------------------------------------------------------------

  async function invoke(cmd, args) {
    if (!IS_TAURI) return mockInvoke(cmd, args);
    return await TAURI.core.invoke(cmd, args || {});
  }

  async function helper(request) {
    return await invoke("helper_call", { request });
  }

  async function readClipboard() {
    try {
      if (navigator.clipboard && navigator.clipboard.readText) {
        const text = await navigator.clipboard.readText();
        if (text && text.trim()) return text.trim();
      }
    } catch (_) {}
    return await invoke("read_clipboard");
  }

  function isActive() {
    return S.status.state === "connected" || S.status.state === "connecting";
  }

  function hasKey() {
    return S.key.trim().length > 0;
  }

  function saveMeta() {
    ls.set("subMeta", JSON.stringify(S.meta));
  }

  // ------------------------------------------------------------------
  // Setup screen
  // ------------------------------------------------------------------

  function isSubscriptionUrl(value) {
    const v = String(value || "").trim().toLowerCase();
    return v.startsWith("https://") || v.startsWith("http://");
  }

  function showSetupError(message) {
    els.setupError.textContent = message || "";
    els.setupError.classList.toggle("hidden", !message);
  }

  function setSaveBusy(busy) {
    els.saveBtn.textContent = busy ? "Обновляю…" : "Сохранить";
    els.saveBtn.disabled = busy;
  }

  function renderSetupSelection() {
    for (const btn of els.protocolRow.querySelectorAll("button")) {
      btn.classList.toggle("selected", (btn.dataset.value || "") === S.draftCarrier);
    }
    for (const btn of els.subIntervalRow.querySelectorAll("button")) {
      btn.classList.toggle("selected", parseInt(btn.dataset.value, 10) === S.subIntervalMinutes);
    }
    rerenderLabels();
  }

  function updateSubStatusView() {
    if (!els.subStatusView) return;
    if (!S.subscriptionUrl) {
      els.subStatusView.textContent = "Вставь ссылку подписки, чтобы ключ, трафик и срок обновлялись автоматически.";
      return;
    }
    let text = S.meta.last > 0 ? "Обновлено: " + formatDateTime(S.meta.last) : "Ещё не обновлялось";
    if (S.meta.status && S.meta.status !== "active") {
      text += " · " + subStatusLabel(S.meta.status);
    }
    if (S.meta.error) text += " · ошибка: " + S.meta.error;
    els.subStatusView.textContent = text;
  }

  function renderCustomSwitches() {
    for (const row of els.customSection.querySelectorAll(".switch-row")) {
      const pref = row.dataset.pref;
      const on = pref === "showUser" ? S.showUser : pref === "showQuota" ? S.showQuota : S.showExpires;
      row.querySelector(".mini-switch").classList.toggle("on", !!on);
    }
  }

  function showSetup(editing) {
    S.setupEditing = !!editing;
    S.draftCarrier = S.carrierChoice;
    els.mainScreen.classList.add("hidden");
    els.setupScreen.classList.remove("hidden");
    els.cancelBtn.classList.toggle("hidden", !S.setupEditing);
    els.customSection.classList.toggle("hidden", !S.setupEditing);
    showSetupError("");
    const input = S.subscriptionUrl || S.key;
    els.keyInput.value = input;
    els.keyInput.setSelectionRange(0, 0);
    renderSetupSelection();
    updateSubStatusView();
    renderCustomSwitches();
    render();
  }

  function showMain() {
    els.setupScreen.classList.add("hidden");
    els.mainScreen.classList.remove("hidden");
    if (document.activeElement === els.keyInput) els.keyInput.blur();
    render();
  }

  async function saveSetup() {
    const input = els.keyInput.value.trim();
    if (!input) {
      showSetupError("Вставьте ключ или ссылку подписки");
      return;
    }
    if (isSubscriptionUrl(input)) {
      await saveSubscriptionSetup(input);
      return;
    }
    if (!input.startsWith("ATP1-")) {
      showSetupError("Нужен ключ ATP1-… или ссылка подписки https://…/sub/…");
      return;
    }
    if (!S.helperInstalled) {
      // Helper will be installed on first connection; accept a syntactically
      // valid key now so the user can reach the main screen.
      const wasActive = isActive();
      S.subscriptionUrl = "";
      ls.remove("subscriptionUrl");
      S.key = input;
      S.carrierChoice = S.draftCarrier;
      ls.set("subscriptionKey", S.key);
      ls.set("carrierChoice", S.carrierChoice);
      S.meta = defaultMeta();
      saveMeta();
      S.servers = [];
      S.pings = {};
      if (wasActive) await disconnect();
      showMain();
      return;
    }
    setSaveBusy(true);
    showSetupError("");
    try {
      const r = await helper({ cmd: "describe", key: input });
      if (!r.ok) {
        setSaveBusy(false);
        showSetupError(r.error || "Некорректный ключ подписки");
        return;
      }
      const wasActive = isActive();
      S.subscriptionUrl = "";
      ls.remove("subscriptionUrl");
      S.key = input;
      S.carrierChoice = S.draftCarrier;
      ls.set("subscriptionKey", S.key);
      ls.set("carrierChoice", S.carrierChoice);
      S.meta = defaultMeta();
      saveMeta();
      S.servers = r.servers || [];
      if (r.name) S.profileName = r.name;
      applyMeta(r);
      if (wasActive) await disconnect();
      await loadCatalog();
      setSaveBusy(false);
      showMain();
      maybeAutoRefreshSubscription();
    } catch (error) {
      setSaveBusy(false);
      showSetupError("Не удалось проверить ключ: " + (errText(error) || "ошибка"));
    }
  }

  async function saveSubscriptionSetup(url) {
    if (S.subRefreshing) return;
    S.subRefreshing = true;
    S.lastSubAttempt = Date.now();
    setSaveBusy(true);
    showSetupError("");
    try {
      if (!S.helperInstalled || helperNeedsUpdate()) {
        try {
          await ensureHelperInstalled(helperNeedsUpdate());
        } catch (error) {
          showSetupError("Не удалось установить помощник: " + (errText(error) || "ошибка"));
          return;
        }
      }
      const r = await helper({ cmd: "fetch_subscription", url, device: S.deviceName });
      if (!r.ok) {
        const message = r.error || "не удалось получить подписку";
        showSetupError("Не удалось получить подписку: " + message);
        return;
      }
      const key = r.key || "";
      if (!key || !key.startsWith("ATP1-")) {
        showSetupError("Сервер подписки не вернул ключ");
        return;
      }
      const wasActive = isActive();
      S.carrierChoice = S.draftCarrier;
      storeSubscriptionResult(url, r);
      await loadCatalog();
      if (wasActive) await disconnect();
      showMain();
      maybeAutoRefreshSubscription();
    } catch (error) {
      showSetupError("Не удалось получить подписку: " + (errText(error) || "ошибка"));
    } finally {
      S.subRefreshing = false;
      setSaveBusy(false);
      updateSubStatusView();
      render();
    }
  }

  function storeSubscriptionResult(url, r) {
    S.key = r.key || S.key;
    S.subscriptionUrl = url;
    ls.set("subscriptionKey", S.key);
    ls.set("subscriptionUrl", url);
    ls.set("carrierChoice", S.carrierChoice);
    S.meta = {
      user: typeof r.user === "string" && r.user ? r.user : S.meta.user,
      quota: r.quota_bytes !== undefined && r.quota_bytes !== null ? r.quota_bytes : -1,
      used: r.used_bytes !== undefined && r.used_bytes !== null ? r.used_bytes : 0,
      expires: r.expires_at !== undefined && r.expires_at !== null ? r.expires_at : -1,
      activeLeases: r.active_leases !== undefined && r.active_leases !== null ? r.active_leases : 0,
      maxDevices: r.max_devices !== undefined && r.max_devices !== null ? r.max_devices : 0,
      status: r.sub_status || "active",
      error: "",
      last: Math.floor(Date.now() / 1000),
    };
    saveMeta();
  }

  // ------------------------------------------------------------------
  // Helper operations
  // ------------------------------------------------------------------

  function applyMeta(r) {
    let changed = false;
    if (typeof r.user === "string" && r.user && S.meta.user !== r.user) {
      S.meta.user = r.user;
      changed = true;
    }
    for (const [field, key] of [
      ["quota_bytes", "quota"],
      ["expires_at", "expires"],
      ["max_devices", "maxDevices"],
      ["used_bytes", "used"],
      ["active_leases", "activeLeases"],
    ]) {
      if (r[field] !== undefined && r[field] !== null && S.meta[key] !== r[field]) {
        S.meta[key] = r[field];
        changed = true;
      }
    }
    if (typeof r.sub_status === "string" && r.sub_status && S.meta.status !== r.sub_status) {
      S.meta.status = r.sub_status;
      changed = true;
    }
    if (changed) saveMeta();
  }

  function applyPingSnapshot(r) {
    if (!r) return;
    if (Array.isArray(r.pings)) {
      const map = {};
      for (const item of r.pings) {
        map[item.name] = {
          rttMs: item.rtt_ms,
          error: item.error,
          done: item.rtt_ms !== null && item.rtt_ms !== undefined ? true : !!item.error,
        };
      }
      S.pings = map;
    }
    if (typeof r.ping_pending === "boolean") {
      S.pingAllPending = r.ping_pending;
    }
  }

  function applyResponse(r) {
    if (!r) return;
    if (r.version) S.helperVersion = r.version;
    if (r.name) S.profileName = r.name;
    if (r.servers) S.servers = r.servers;
    applyMeta(r);
    applyPingSnapshot(r);
    if (r.status) S.status = r.status;
  }

  async function loadCatalog() {
    if (!hasKey() || S.catalogLoading) return;
    S.catalogLoading = true;
    S.lastCatalogAttempt = Date.now();
    const key = S.key;
    try {
      const r = await helper({ cmd: "describe", key });
      if (key !== S.key) return;
      if (r && r.ok) {
        if (r.name) S.profileName = r.name;
        if (r.servers) {
          S.servers = r.servers;
          const names = new Set(S.servers.map((srv) => srv.name));
          if (!isAutoSelection(S.serverSelection) && !names.has(S.serverSelection)) {
            S.serverSelection = AUTO;
            ls.set("serverSelection", AUTO);
          }
        }
        applyMeta(r);
        render();
      }
    } catch (_) {
      // Helper not installed yet; the catalog will load after installation.
    } finally {
      S.catalogLoading = false;
    }
  }

  async function pingAll() {
    if (!hasKey() || S.pingAllPending) return;
    S.pingAllPending = true;
    updateServerSheet();
    const key = S.key;
    const req = { cmd: "ping_servers", key };
    if (S.carrierChoice) req.carrier = S.carrierChoice;
    try {
      const r = await helper(req);
      if (key === S.key && r && r.ok) {
        if (r.servers && r.servers.length) S.servers = r.servers;
        applyPingSnapshot(r);
        if (S.sheetOpen) {
          buildServerRows();
          updateServerSheet();
        }
      } else {
        S.pingAllPending = false;
      }
    } catch (_) {
      // Leave dashes when helper cannot be reached.
      S.pingAllPending = false;
    }
    updateServerSheet();
  }

  async function requestPing() {
    if (S.status.state !== "connected" || S.status.ping_pending) return;
    try {
      const r = await helper({ cmd: "request_ping" });
      applyResponse(r);
      render();
    } catch (_) {}
  }

  async function refresh() {
    if (S.refreshing) return;
    S.refreshing = true;
    try {
      const r = await helper({ cmd: "status" });
      S.helperInstalled = true;
      applyResponse(r);
      if (S.servers.length === 0 && hasKey() && Date.now() - S.lastCatalogAttempt > 3000) {
        loadCatalog();
      }
      maybeAutoRefreshSubscription();
    } catch (_) {
      S.helperInstalled = false;
      if (S.status.state !== "disconnected" && !S.installing && !S.busy) {
        S.status = {
          state: "disconnected",
          carrier: "",
          handshake_ms: null,
          rtt_ms: null,
          server: "",
          ping_pending: false,
          uptime_secs: 0,
          message: "",
        };
      }
    } finally {
      S.refreshing = false;
      render();
    }
  }

  function helperNeedsUpdate() {
    return !!(S.helperInstalled && S.appVersion && S.helperVersion && S.helperVersion !== S.appVersion);
  }

  async function ensureHelperInstalled(force) {
    if (S.helperInstalled && !force) return;
    if (S.installing) throw new Error("установка помощника уже выполняется");
    S.installing = true;
    try {
      await invoke("install_helper");
      let lastError = null;
      for (let i = 0; i < 20; i++) {
        try {
          const r = await helper({ cmd: "status" });
          S.helperInstalled = true;
          S.helperVersion = "";
          applyResponse(r);
          return;
        } catch (error) {
          lastError = error;
          await sleep(200);
        }
      }
      throw lastError || new Error("помощник не запустился");
    } finally {
      S.installing = false;
    }
  }

  async function installHelperThenConnect() {
    if (S.installing) return;
    S.busy = true;
    try {
      await ensureHelperInstalled(true);
      S.busy = false;
      await loadCatalog();
      await connect();
    } catch (error) {
      S.busy = false;
      S.errorText = errText(error) || "Не удалось установить системный помощник";
      render();
    }
  }

  async function connect() {
    if (!hasKey()) {
      showSetup(false);
      return;
    }
    S.errorText = "";
    S.busy = true;
    if (!S.helperInstalled || helperNeedsUpdate()) {
      await installHelperThenConnect();
      return;
    }
    try {
      const req = {
        cmd: "connect",
        key: S.key,
        server: S.serverSelection || AUTO,
        device: S.deviceName,
      };
      if (S.carrierChoice) req.carrier = S.carrierChoice;
      const r = await helper(req);
      S.busy = false;
      S.helperInstalled = true;
      applyResponse(r);
      if (!r.ok) S.errorText = r.error || "Не удалось подключиться";
    } catch (error) {
      S.busy = false;
      if (!S.helperInstalled) {
        await installHelperThenConnect();
        return;
      }
      S.errorText = errText(error) || "Не удалось подключиться";
    }
    render();
  }

  async function disconnect() {
    S.busy = true;
    S.errorText = "";
    try {
      const r = await helper({ cmd: "disconnect" });
      applyResponse(r);
    } catch (error) {
      S.errorText = errText(error) || "";
      S.status = {
        state: "disconnected",
        carrier: "",
        handshake_ms: null,
        rtt_ms: null,
        server: "",
        ping_pending: false,
        uptime_secs: 0,
        message: "",
      };
    } finally {
      S.busy = false;
      render();
    }
  }

  function toggle() {
    if (isActive()) {
      disconnect();
    } else {
      connect();
    }
  }

  // ------------------------------------------------------------------
  // Subscription refresh
  // ------------------------------------------------------------------

  async function refreshSubscription(manual) {
    if (!S.subscriptionUrl || S.subRefreshing) return;
    S.subRefreshing = true;
    S.lastSubAttempt = Date.now();
    updateSubStatusView();
    updateServerSheet();
    const url = S.subscriptionUrl;
    try {
      const r = await helper({ cmd: "fetch_subscription", url, device: S.deviceName });
      if (url !== S.subscriptionUrl) return;
      if (r && r.ok && r.key) {
        storeSubscriptionResult(url, r);
        await loadCatalog();
        updateSubStatusView();
        if (S.sheetOpen) {
          buildServerRows();
          updateServerSheet();
        }
        if (manual) {
          const status = r.sub_status || "active";
          showToast(status === "active" ? "Подписка обновлена" : "Подписка: " + subStatusLabel(status));
        }
      } else {
        const message = (r && r.error) || "не удалось обновить подписку";
        S.meta.error = message;
        saveMeta();
        updateSubStatusView();
        updateServerSheet();
        if (manual) showToast("Не удалось обновить: " + message);
      }
    } catch (error) {
      const message = errText(error) || "не удалось обновить подписку";
      S.meta.error = message;
      saveMeta();
      updateSubStatusView();
      updateServerSheet();
      if (manual) showToast("Не удалось обновить подписку");
    } finally {
      S.subRefreshing = false;
      updateSubStatusView();
      updateServerSheet();
      render();
    }
  }

  function maybeAutoRefreshSubscription() {
    if (!S.subscriptionUrl || S.subRefreshing) return;
    const now = Date.now();
    if (S.lastSubAttempt > 0 && now - S.lastSubAttempt < 60000) return;
    const lastMs = (S.meta.last || 0) * 1000;
    const intervalMs = S.subIntervalMinutes * 60 * 1000;
    if (lastMs === 0 || now - lastMs >= intervalMs) {
      refreshSubscription(false);
    }
  }

  // ------------------------------------------------------------------
  // Server sheet
  // ------------------------------------------------------------------

  function buildServerRows() {
    els.serverRows.textContent = "";
    S.sheetRows = [];
    const addRow = (label, value, isAuto) => {
      const row = document.createElement("div");
      row.className = "server-row";
      row.dataset.value = value;
      const nameEl = document.createElement("span");
      nameEl.className = "name";
      nameEl.textContent = label;
      const pingEl = document.createElement("span");
      pingEl.className = "ping" + (isAuto ? " hidden" : "");
      const checkEl = document.createElement("span");
      checkEl.className = "check";
      row.appendChild(nameEl);
      row.appendChild(pingEl);
      row.appendChild(checkEl);
      row.addEventListener("click", () => selectServer(value));
      els.serverRows.appendChild(row);
      S.sheetRows.push({ value, isAuto, row, nameEl, pingEl, checkEl });
    };
    addRow("Авто", AUTO, true);
    for (const srv of S.servers) {
      addRow(srv.name, srv.name, false);
    }
  }

  function updateServerSheet() {
    if (!S.sheetOpen) return;
    els.sheetTitle.textContent = S.servers.length > 1 ? `Сервер · ${S.servers.length}` : "Сервер";
    const hasSub = !!S.subscriptionUrl;
    els.refreshSubBtn.classList.toggle("hidden", !hasSub);
    els.refreshSubBtn.textContent = S.subRefreshing ? "…" : "Обновить";
    els.refreshSubBtn.disabled = S.subRefreshing;
    els.pingAllBtn.textContent = S.pingAllPending ? "Пинг…" : "Пропинговать все";
    els.pingAllBtn.disabled = S.pingAllPending;

    const selection = S.serverSelection || AUTO;
    for (const row of S.sheetRows) {
      const selected = row.isAuto ? isAutoSelection(selection) : row.value === selection;
      row.row.classList.toggle("selected", selected);
      row.checkEl.textContent = selected ? "✓" : "";
      if (row.isAuto) {
        row.pingEl.classList.add("hidden");
        continue;
      }
      row.pingEl.classList.remove("hidden");
      const entry = S.pings[row.value];
      let text;
      if (!entry || !entry.done) {
        text = S.pingAllPending ? "…" : "—";
      } else if (entry.rttMs > 0) {
        text = `${Math.round(entry.rttMs)} мс`;
      } else {
        text = "—";
      }
      if (row.pingEl.textContent !== text) row.pingEl.textContent = text;
    }
  }

  function openServerSheet() {
    if (!hasKey()) {
      showSetup(false);
      return;
    }
    loadCatalog();
    S.pings = {};
    S.pingAllPending = false;
    S.sheetOpen = true;
    els.sheetRoot.classList.remove("hidden");
    buildServerRows();
    updateServerSheet();
    pingAll();
  }

  function closeServerSheet() {
    S.sheetOpen = false;
    els.sheetRoot.classList.add("hidden");
    S.sheetRows = [];
    els.serverRows.textContent = "";
  }

  async function selectServer(value) {
    if (value === S.serverSelection) {
      closeServerSheet();
      return;
    }
    S.serverSelection = value;
    ls.set("serverSelection", value);
    const wasActive = isActive();
    closeServerSheet();
    render();
    if (wasActive) {
      await disconnect();
      if (!isActive() && hasKey()) await connect();
    }
  }

  // ------------------------------------------------------------------
  // Rendering
  // ------------------------------------------------------------------

  function currentServerLabel() {
    if (S.servers.length === 1) return S.servers[0].name;
    const selection = S.serverSelection || AUTO;
    const current = S.status.server || "";
    if (!isAutoSelection(selection)) {
      if (S.status.state === "connected" && current && current !== selection) {
        return `${selection} → ${current}`;
      }
      return selection;
    }
    if (current) return `Авто · ${current}`;
    return "Авто";
  }

  function buildInfoLine() {
    const parts = [];
    if (S.showUser && S.meta.user) parts.push(S.meta.user);
    if (S.showQuota) {
      if (S.meta.used >= 0) {
        if (S.meta.quota >= 0) {
          parts.push(`${formatBytes(S.meta.used)} / ${formatBytes(S.meta.quota)}`);
        } else {
          parts.push(formatBytes(S.meta.used));
        }
      } else {
        parts.push(S.meta.quota >= 0 ? "лимит " + formatBytes(S.meta.quota) : "без лимита");
      }
    }
    if (S.showExpires) {
      if (S.meta.expires > 0) {
        parts.push("до " + formatExpiry(S.meta.expires));
      } else {
        parts.push("бессрочно");
      }
    }
    return parts.join(" · ");
  }

  function rerenderLabels() {
    els.serverLabel.textContent = currentServerLabel();
    els.infoView.textContent = buildInfoLine();
    els.infoView.classList.toggle("hidden", !els.infoView.textContent);
  }

  function render() {
    const state = S.status.state;
    const active = isActive();

    els.toggle.classList.toggle("on", active);
    els.toggle.setAttribute("aria-checked", active ? "true" : "false");
    rerenderLabels();

    if (state === "connected") {
      els.statusText.textContent = "Подключено";
      els.pingBtn.classList.remove("hidden");
      if (S.status.ping_pending) {
        els.pingBtn.textContent = "Пинг…";
      } else if (S.status.rtt_ms && S.status.rtt_ms > 0) {
        els.pingBtn.textContent = `Пинг ${Math.round(S.status.rtt_ms)} мс`;
      } else {
        els.pingBtn.textContent = "Пинг — нажми";
      }
    } else if (state === "connecting") {
      const message = S.status.message || "";
      if (message.includes("Выбор сервера")) {
        els.statusText.textContent = "Выбор сервера…";
      } else if (message && message !== "connecting") {
        els.statusText.textContent = "Переподключение…";
      } else {
        els.statusText.textContent = "Подключение…";
      }
      els.pingBtn.classList.add("hidden");
    } else if (state === "error") {
      els.statusText.textContent = "Ошибка";
      els.pingBtn.classList.add("hidden");
    } else {
      els.statusText.textContent = "Отключено";
      els.pingBtn.classList.add("hidden");
    }

    let errorMessage = "";
    if (state === "error") {
      errorMessage = S.status.message || "Не удалось подключиться";
    } else if (S.errorText) {
      errorMessage = S.errorText;
    }
    els.errorView.textContent = errorMessage;
    els.errorView.classList.toggle("hidden", !errorMessage);

    if (!els.setupScreen.classList.contains("hidden")) {
      updateSubStatusView();
    }
    updateServerSheet();
  }

  function showToast(message) {
    els.toast.textContent = message;
    els.toast.classList.remove("hidden");
    if (S.toastTimer) clearTimeout(S.toastTimer);
    S.toastTimer = setTimeout(() => {
      els.toast.classList.add("hidden");
    }, 2000);
  }

  // ------------------------------------------------------------------
  // Events
  // ------------------------------------------------------------------

  function bindEvents() {
    els.toggle.addEventListener("click", toggle);
    els.serverBtn.addEventListener("click", openServerSheet);
    els.settingsBtn.addEventListener("click", () => showSetup(true));
    els.pingBtn.addEventListener("click", () => requestPing());

    els.keyInput.addEventListener("input", () => showSetupError(""));
    els.keyInput.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        saveSetup();
      }
    });
    els.pasteBtn.addEventListener("click", async () => {
      try {
        const text = await readClipboard();
        if (!text) {
          showSetupError("Буфер обмена пуст");
          return;
        }
        els.keyInput.value = text;
        showSetupError("");
        els.keyInput.focus();
      } catch (_) {
        showSetupError("Буфер обмена пуст");
      }
    });
    els.protocolRow.addEventListener("click", (event) => {
      const btn = event.target.closest("button");
      if (!btn) return;
      S.draftCarrier = btn.dataset.value || "";
      renderSetupSelection();
    });
    els.subIntervalRow.addEventListener("click", (event) => {
      const btn = event.target.closest("button");
      if (!btn) return;
      S.subIntervalMinutes = normalizeInterval(parseInt(btn.dataset.value, 10));
      ls.set("subIntervalMinutes", S.subIntervalMinutes);
      ls.remove("subIntervalHours");
      renderSetupSelection();
      updateSubStatusView();
    });
    els.customSection.addEventListener("click", (event) => {
      const row = event.target.closest(".switch-row");
      if (!row) return;
      const pref = row.dataset.pref;
      if (pref === "showUser") {
        S.showUser = !S.showUser;
        ls.set("showUser", S.showUser ? "1" : "0");
      } else if (pref === "showQuota") {
        S.showQuota = !S.showQuota;
        ls.set("showQuota", S.showQuota ? "1" : "0");
      } else if (pref === "showExpires") {
        S.showExpires = !S.showExpires;
        ls.set("showExpires", S.showExpires ? "1" : "0");
      }
      renderCustomSwitches();
      render();
    });
    els.cancelBtn.addEventListener("click", () => showMain());
    els.saveBtn.addEventListener("click", () => saveSetup());

    els.sheetBackdrop.addEventListener("click", closeServerSheet);
    els.refreshSubBtn.addEventListener("click", () => refreshSubscription(true));
    els.pingAllBtn.addEventListener("click", pingAll);

    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape") return;
      if (S.sheetOpen) {
        closeServerSheet();
      } else if (S.setupEditing && !els.setupScreen.classList.contains("hidden")) {
        showMain();
      }
    });

    els.minBtn.addEventListener("click", async () => {
      if (!IS_TAURI) return;
      try { await TAURI.window.getCurrentWindow().minimize(); } catch (_) {}
    });
    els.closeBtn.addEventListener("click", async () => {
      if (!IS_TAURI) return;
      try { await TAURI.window.getCurrentWindow().close(); } catch (_) {}
    });

    if (IS_TAURI) {
      try {
        TAURI.event.listen("tray-toggle", () => toggle());
      } catch (_) {}
    }
  }

  async function ensureDeviceName() {
    if (S.deviceName) return;
    let host = "Windows";
    try {
      host = (await invoke("hostname")) || "Windows";
    } catch (_) {}
    const suffix = Math.floor(Math.random() * 0x10000).toString(16).padStart(4, "0");
    S.deviceName = `Windows · ${host} · ${suffix}`;
    ls.set("deviceName", S.deviceName);
  }

  function applyDemoPreset() {
    if (IS_TAURI) return;
    const params = new URLSearchParams(window.location.search);
    const demo = params.get("demo");
    if (!demo) return;
    S.demoMode = true;
    try { window.localStorage.clear(); } catch (_) {}
    S.deviceName = "Windows · DESKTOP-DEMO · 7a3f";
    S.serverSelection = AUTO;
    S.carrierChoice = "";
    S.draftCarrier = "";
    S.subscriptionUrl = "";
    S.servers = [];
    S.pings = {};
    S.meta = defaultMeta();
    S.showUser = true;
    S.showQuota = true;
    S.showExpires = true;
    if (demo === "setup" || demo === "url") {
      S.key = "";
      S.subscriptionUrl = "";
      S.setupEditing = false;
      return;
    }
    S.key = mock.key;
    S.subscriptionKey = mock.key;
    S.carrierChoice = "";
    S.serverSelection = AUTO;
    S.servers = mock.servers.slice();
    S.meta = {
      user: "demo",
      quota: mock.meta.quota,
      used: 1824522240,
      expires: mock.meta.expires,
      activeLeases: 1,
      maxDevices: 5,
      status: "active",
      error: "",
      last: Math.floor(Date.now() / 1000) - 1800,
    };
    if (demo === "connected") {
      mock.status = {
        state: "connected",
        carrier: "tls",
        handshake_ms: 84,
        rtt_ms: 41,
        server: "Финляндия",
        ping_pending: false,
        uptime_secs: 3725,
        message: "",
      };
      S.status = Object.assign({}, mock.status);
    } else if (demo === "settings") {
      S.subscriptionUrl = "https://vpn.example.com/sub/demo";
      S.meta.used = 1824522240;
      S.meta.last = Math.floor(Date.now() / 1000) - 1800;
      S.meta.status = "active";
    } else if (demo === "servers") {
      mock.status = {
        state: "disconnected",
        carrier: "",
        handshake_ms: null,
        rtt_ms: null,
        server: "",
        ping_pending: false,
        uptime_secs: 0,
        message: "",
      };
    }
  }

  async function init() {
    bindEvents();
    applyDemoPreset();
    ls.set("subIntervalMinutes", S.subIntervalMinutes);
    ls.remove("subIntervalHours");
    try {
      S.appVersion = (await invoke("app_version")) || "";
    } catch (_) {}
    await ensureDeviceName();
    const params = new URLSearchParams(window.location.search);
    const demo = !IS_TAURI ? params.get("demo") : null;
    if (!isAutoSelection(S.serverSelection) && S.servers.length && !S.servers.some((s) => s.name === S.serverSelection)) {
      S.serverSelection = AUTO;
    }
    render();
    if (demo === "setup" || demo === "url") {
      showSetup(false);
      if (demo === "url") {
        els.keyInput.value = "https://vpn.example.com/sub/demo";
      }
    } else if (hasKey()) {
      showMain();
      loadCatalog();
    } else {
      showSetup(false);
    }
    if (demo === "settings") {
      showSetup(true);
    } else if (demo === "servers") {
      openServerSheet();
    }
    await refresh();
    setInterval(refresh, 700);
    maybeAutoRefreshSubscription();
    window.__atp = { S, showSetup, showMain, openServerSheet, closeServerSheet, refresh, toggle };
  }

  init();
})();
