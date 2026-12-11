// 主管調閱原文頁：輸入主管存取碼、用代號調閱原文、檢查封存完整性（預設收合）。
// 調閱紀錄照樣寫進本機檔與 Elasticsearch，只是這一頁不列出來。
// 純 JavaScript，不用框架。原文是不可信的 log 內容，一律用 textContent 放進畫面，不用 innerHTML。
"use strict";

(() => {
  // 主管 session 只放在這個分頁的 sessionStorage（關掉分頁就要重新輸入），每個 API 請求帶 X-Archive-Session
  const SESSION_KEY = "archiveSession";
  const FAILED = "處理失敗，請再試一次";
  const UNREACHABLE = "連不上閘門，請確認閘門有在執行，再重新整理";
  const NEED_TIMES = "請填開始和結束時間";
  const RANGES = { "15m": 15 * 60e3, "1h": 60 * 60e3, "24h": 24 * 60 * 60e3, "7d": 7 * 24 * 60 * 60e3 };
  const STATUS = {
    ok: { label: "解密成功", chip: "chip" },
    tampered: { label: "內容被改過，解不開", chip: "chip off",
                note: "這一筆的密文驗證不過，可能被改過或損壞，所以不顯示原文。" },
    missing: { label: "封存中找不到", chip: "chip amber",
               note: "Elasticsearch 有這筆 log，封存裡卻找不到它的編號，可能封存被刪掉一部分。" },
  };

  const getSession = () => { try { return sessionStorage.getItem(SESSION_KEY) || ""; } catch (_) { return ""; } };
  const setSession = (s) => { try { sessionStorage.setItem(SESSION_KEY, s); } catch (_) { /* 存不了就只用這次 */ } };
  const clearSession = () => { try { sessionStorage.removeItem(SESSION_KEY); } catch (_) { /* 沒關係 */ } };
  let memorySession = "";  // sessionStorage 不能用時的備援
  const session = () => getSession() || memorySession;
  // 用帳號密碼登入（Demo 模式）時的角色；用存取碼登入或沒載入 nav.js 時是 null
  const demoRole = () => (window.DLPNav && window.DLPNav.user() ? window.DLPNav.user().role : null);

  // ---- 小工具 --------------------------------------------------------------------------
  function el(tag, props = {}, ...kids) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "testid") node.dataset.testid = value;
      else if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else node.setAttribute(key, value === true ? "" : value);
    }
    for (const kid of kids.flat()) {
      if (kid !== null && kid !== undefined && kid !== false) node.append(kid);  // 字串一律成為文字節點
    }
    return node;
  }
  const $ = (id) => document.getElementById(id);
  const pad = (n) => String(n).padStart(2, "0");

  // 瀏覽器的本機時間，帶時區（例如 2026-11-01T09:00:00+08:00）
  function isoLocal(d) {
    const off = -d.getTimezoneOffset();
    const sign = off >= 0 ? "+" : "-";
    const abs = Math.abs(off);
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
      + `:${pad(d.getSeconds())}${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
  }
  // datetime-local 輸入框用的格式（本機時間到分鐘）
  const inputLocal = (d) => isoLocal(d).slice(0, 16);

  function showTime(iso) {
    const m = /^(\d{4}-\d\d-\d\d)T(\d\d:\d\d(?::\d\d)?)/.exec(iso || "");
    return m ? `${m[1]} ${m[2]}` : "";
  }

  class ApiError extends Error {
    constructor(message, status = 0) { super(message); this.status = status; }
  }

  // 401／403（session 過期或不對）時回到登入畫面；登入本身輸錯存取碼不算。
  // 用主管帳號密碼登入的：回登入頁顯示「登入已過期」；用工程師帳號的：顯示不能調閱
  async function api(method, url, body) {
    const opts = { method, headers: {}, credentials: "omit", cache: "no-store" };
    const sid = session();
    if (sid) opts.headers["X-Archive-Session"] = sid;
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    let res;
    try {
      res = await fetch(url, opts);
    } catch (_) {
      throw new ApiError(UNREACHABLE);
    }
    let data = null;
    try { data = await res.json(); } catch (_) { /* 不是 JSON */ }
    if (!res.ok) {
      const message = data && typeof data.error === "string" ? data.error : FAILED;
      if (res.status === 404) showOff(message);
      else if ((res.status === 401 || res.status === 403) && !url.endsWith("/api/login")) needLogin(message);
      throw new ApiError(message, res.status);
    }
    return data;
  }

  // ---- 畫面切換 ------------------------------------------------------------------------
  const SCREENS = ["sup-loading", "sup-off-box", "page-error-box", "sup-login", "sup-denied", "sup-main"];
  function only(id) {
    for (const s of SCREENS) $(s).hidden = s !== id;
  }

  function showOff(message) {
    clearSession();
    memorySession = "";
    $("sup-off").textContent = message;
    only("sup-off-box");
  }

  function showLogin(message) {
    clearSession();
    memorySession = "";
    const error = $("sup-login-error");
    error.textContent = message || "";
    error.hidden = !message;
    only("sup-login");
    $("sup-token").focus();
  }

  function needLogin(message) {
    const role = demoRole();
    if (role === "manager") window.DLPNav.expired();
    else if (role === "engineer") showDenied();
    else showLogin(message);
  }

  function showDenied() {
    clearSession();
    memorySession = "";
    only("sup-denied");
  }

  function showPageError(message) {
    $("page-error").textContent = message;
    only("page-error-box");
  }

  // ---- 登入 ----------------------------------------------------------------------------
  let loggingIn = false;
  async function login() {
    if (loggingIn) return;
    const input = $("sup-token");
    const token = input.value;
    input.value = "";  // 存取碼不留在畫面上
    const error = $("sup-login-error");
    error.hidden = true;
    if (!token) {
      error.textContent = "請輸入主管存取碼";
      error.hidden = false;
      return;
    }
    loggingIn = true;
    $("sup-login-btn").disabled = true;
    try {
      const { session: sid } = await api("POST", "/admin/archive/api/login", { token });
      setSession(sid);
      memorySession = sid;
      await load();
    } catch (e) {
      if (e.status !== 404) {
        error.textContent = e.message;
        error.hidden = false;
      }
    } finally {
      loggingIn = false;
      $("sup-login-btn").disabled = false;
    }
  }

  // ---- 主畫面 --------------------------------------------------------------------------
  function renderState(st) {
    $("archive-off-box").hidden = st.enabled;
    $("sup-archive-off").textContent = st.message || "";
    $("lookup-box").hidden = !st.enabled;
    $("verify-box").hidden = !st.enabled;
    if (st.prefixes && st.prefixes.length) {
      $("lookup-code").placeholder = `例如 ${st.prefixes[0]}3f9a1c0be27d`;
    }
  }

  async function load() {
    const hadSession = !!session();
    // 工程師帳號沒有主管 session：不打 API、不給存取碼輸入框
    if (!hadSession && demoRole() === "engineer") {
      showDenied();
      return;
    }
    try {
      const st = await api("GET", "/admin/archive/api/state");
      renderState(st);
      only("sup-main");
    } catch (e) {
      // 一打開還沒登入：直接顯示輸入框，不必先出現紅字
      if (!hadSession && e.status === 403) $("sup-login-error").hidden = true;
      if (e.status === 0 || e.status >= 500 || e.status === 409 || e.status === 400) showPageError(e.message);
      // 404 已顯示尚未啟用、401／403 已回到登入畫面
    }
  }

  // ---- 用代號調閱 ----------------------------------------------------------------------
  function selectedRange() {
    const pick = $("lookup-range").value;
    if (pick !== "custom") {
      const end = new Date();
      return { start: isoLocal(new Date(end.getTime() - RANGES[pick])), end: isoLocal(end) };
    }
    const s = $("lookup-start").value;
    const e = $("lookup-end").value;
    if (!s || !e) return null;
    const start = new Date(s);  // datetime-local 依瀏覽器的本機時間解讀
    const end = new Date(e);
    if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return null;
    return { start: isoLocal(start), end: isoLocal(end) };
  }

  function onRangeChange() {
    const custom = $("lookup-range").value === "custom";
    $("lookup-custom").hidden = !custom;
    if (custom && !$("lookup-start").value && !$("lookup-end").value) {
      const now = new Date();
      $("lookup-start").value = inputLocal(new Date(now.getTime() - RANGES["24h"]));
      $("lookup-end").value = inputLocal(now);
    }
  }

  function card(item) {
    const st = STATUS[item.status] || { label: item.status, chip: "chip gray" };
    const body = item.record
      ? el("pre", { class: "arc-record", text: JSON.stringify(item.record, null, 2) })
      : el("p", { class: "muted", text: st.note || "" });
    return el("div", { class: "arc-card", testid: "lookup-card" },
      el("div", { class: "arc-card-head" },
        el("span", { class: "arc-time", text: item.date ? showTime(item.date) : "（沒有時間）" }),
        el("span", { class: st.chip, testid: "lookup-status", text: st.label }),
        el("span", { class: "muted mono", text: `封存編號 ${item.archive_id}` })),
      body);
  }

  function renderResults(res) {
    const parts = [
      el("p", { class: "arc-count", text: `找到 ${res.count} 筆` }),
    ];
    if (res.truncated) {
      parts.push(el("p", { class: "lookup-error", testid: "lookup-truncated",
                           text: "超過 500 筆，只顯示最早的 500 筆；請縮小時間範圍再查" }));
    }
    if (res.chain) {
      parts.push(el("p", { class: res.chain.ok ? "arc-ok" : "lookup-error", testid: "lookup-chain",
                           text: res.chain.summary }));
    }
    if (!res.items.length) {
      parts.push(el("p", { class: "muted", text: "這段時間內沒有找到含這個代號的 log" }));
    }
    parts.push(...res.items.map(card));
    $("lookup-results").replaceChildren(...parts);
  }

  let looking = false;
  async function runLookup() {
    if (looking) return;
    const error = $("lookup-error");
    const showError = (message) => { error.textContent = message; error.hidden = false; };
    error.hidden = true;
    $("lookup-results").replaceChildren();
    const range = selectedRange();
    if (!range) {
      showError(NEED_TIMES);
      return;
    }
    looking = true;
    $("lookup-submit").disabled = true;
    // 解密要一點時間：結果區塊先顯示「調閱中」
    const results = $("lookup-results");
    results.setAttribute("aria-busy", "true");
    results.replaceChildren(el("div", { class: "arc-loading", testid: "lookup-loading" },
      el("span", { class: "spinner", "aria-hidden": "true" }), "調閱中，正在解開加密封存…"));
    try {
      const res = await api("POST", "/admin/archive/api/lookup", {
        code: $("lookup-code").value.trim(), start: range.start, end: range.end, reason: $("lookup-reason").value,
      });
      $("lookup-reason").value = "";  // 每次調閱都要重寫原因
      renderResults(res);
    } catch (e) {
      results.replaceChildren();
      if (e.status !== 401 && e.status !== 403 && e.status !== 404) showError(e.message);
    } finally {
      results.removeAttribute("aria-busy");
      looking = false;
      $("lookup-submit").disabled = false;
    }
  }

  // ---- 完整性檢查 ----------------------------------------------------------------------
  // 三道檢查分開列：做了什麼、檢查多少、結果；有問題時列在抓到它的那一道底下
  const CHECK_STATUS = {
    ok: { icon: "✅", label: "通過" },
    fail: { icon: "❌", label: "抓到問題" },
    partial: { icon: "⚠️", label: "只做了一部分" },
    skip: { icon: "⏭️", label: "這次沒做" },
  };

  function checkRow(check, problems) {
    const st = CHECK_STATUS[check.status] || { icon: "", label: check.status };
    const mine = problems.filter((p) => p.check === check.key);
    return el("div", { class: `verify-check is-${check.status}`, testid: `verify-check-${check.key}`,
                       "data-status": check.status },
      el("div", { class: "verify-check-head" },
        el("span", { class: "verify-icon", "aria-hidden": "true", text: st.icon }),
        el("b", { text: check.title }),
        el("span", { class: "verify-status", testid: "verify-status", text: st.label })),
      el("p", { class: "verify-detail", text: check.detail }),
      mine.length ? el("ul", { class: "problems" }, mine.map((p) => el("li", { text: p.message }))) : null);
  }

  function problemList(title, items, cls) {
    return [el("p", { class: "arc-list-title", text: title }),
            el("ul", { class: cls }, items.map((p) => el("li", { text: p.message })))];
  }

  let verifying = false;
  async function runVerify() {
    if (verifying) return;
    const box = $("verify-result");
    box.hidden = false;
    box.replaceChildren(el("p", { class: "muted", text: "檢查中…" }));
    verifying = true;
    $("verify-submit").disabled = true;
    try {
      const res = await api("POST", "/admin/archive/api/verify", {
        start: $("verify-start").value || null, end: $("verify-end").value || null,
      });
      const parts = [el("p", { class: res.ok ? "arc-ok" : "lookup-error", testid: "verify-summary",
                               text: res.summary })];
      if (res.checks) {
        parts.push(el("div", { class: "verify-checks" }, res.checks.map((c) => checkRow(c, res.problems))));
      } else if (res.problems.length) {
        parts.push(...problemList("發現的問題：", res.problems, "problems"));
      }
      if (res.breaks.length) parts.push(...problemList("開新鏈的地方：", res.breaks, "arc-breaks"));
      box.replaceChildren(...parts);
    } catch (e) {
      if (e.status === 401 || e.status === 403 || e.status === 404) box.hidden = true;
      else box.replaceChildren(el("p", { class: "lookup-error", text: e.message }));
    } finally {
      verifying = false;
      $("verify-submit").disabled = false;
    }
  }

  // ---- 開始 ----------------------------------------------------------------------------
  $("sup-login-btn").addEventListener("click", login);
  $("sup-token").addEventListener("keydown", (e) => { if (e.key === "Enter") login(); });
  $("lookup-range").addEventListener("change", onRangeChange);
  $("lookup-submit").addEventListener("click", runLookup);
  $("lookup-code").addEventListener("keydown", (e) => { if (e.key === "Enter") runLookup(); });
  $("verify-submit").addEventListener("click", runVerify);
  load();
})();
