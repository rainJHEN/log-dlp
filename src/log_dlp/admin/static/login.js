// Demo 模式的帳號密碼登入頁（/admin/login）。
// 先問 GET /admin/login/api 是不是 Demo 模式：是才放上登入表單與 Demo 帳號表，不是就只顯示說明。
// 登入成功把 session 存進這個分頁的 sessionStorage（設定畫面、調閱頁原本用的 key），再導到 next。
// 純 JavaScript，不用框架；畫面文字一律用 textContent，不用 innerHTML。
"use strict";

(() => {
  const API = "/admin/login/api";
  const OFF = "帳號密碼登入只在 Demo 模式提供。平常請用設定畫面網址裡的存取碼、或主管存取碼。";
  const FAILED = "處理失敗，請再試一次";
  const UNREACHABLE = "連不上閘門，請確認閘門有在執行，再重新整理";
  const NEED_BOTH = "請輸入帳號和密碼";
  const BUSY_TEXT = "登入中…";
  // 登入成功前一律先清掉的 key（換帳號時不能留著前一個帳號的主管 session）
  const KEYS = { admin: "dlp_admin_session", archive: "archiveSession", user: "dlp_demo_user" };

  const $ = (id) => document.getElementById(id);
  const show = (node, on) => { node.hidden = !on; };

  async function request(method, body) {
    const opts = { method, headers: {}, credentials: "omit", cache: "no-store" };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const r = await fetch(API, opts);
    let data = {};
    try { data = await r.json(); } catch (_) { /* 不是 JSON 就當成沒有內容 */ }
    return { ok: r.ok, data };
  }

  function saveSessions(data) {
    try {
      for (const key of Object.values(KEYS)) sessionStorage.removeItem(key);
      // 工程師只有設定畫面的 session、主管只有調閱頁的
      if (data.admin_session) sessionStorage.setItem(KEYS.admin, data.admin_session);
      if (data.archive_session) sessionStorage.setItem(KEYS.archive, data.archive_session);
      sessionStorage.setItem(KEYS.user, JSON.stringify({ role: data.role, username: data.username }));
      return true;
    } catch (_) {
      return false;  // 存不了（例如瀏覽器擋掉）就沒辦法帶著 session 換頁
    }
  }

  // 只導到 /admin 底下，不照單全收伺服器給的網址
  const safeNext = (next) => (typeof next === "string" && /^\/admin(\/[a-z]*)?$/.test(next) ? next : "/admin");

  function startForm() {
    const tpl = $("tpl-demo");
    $("login-body").append(tpl.content.cloneNode(true));
    show($("login-demo-chip"), true);

    const form = $("login-form");
    const user = $("login-username");
    const pass = $("login-password");
    const toggle = $("login-toggle-password");
    const submit = $("login-submit");
    const error = $("login-error");
    let busy = false;

    // 帳號過期被導回來（?expired=1）：顯示一次，再把參數從網址列拿掉
    if (new URLSearchParams(location.search).get("expired") === "1") {
      show($("login-expired"), true);
      history.replaceState(null, "", location.pathname);
    }

    function showError(text) {
      $("login-error-text").textContent = text;
      show(error, true);
    }

    function setBusy(on) {
      busy = on;
      submit.disabled = on;
      submit.setAttribute("aria-busy", on ? "true" : "false");
      show($("login-spinner"), on);
      $("login-submit-text").textContent = on ? BUSY_TEXT : "登入";
    }

    toggle.addEventListener("click", () => {
      const reveal = pass.type === "password";
      pass.type = reveal ? "text" : "password";
      toggle.setAttribute("aria-label", reveal ? "隱藏密碼" : "顯示密碼");
      show($("icon-eye"), !reveal);
      show($("icon-eye-off"), reveal);
    });

    for (const row of document.querySelectorAll("[data-account]")) {
      row.addEventListener("click", () => {
        user.value = row.dataset.account;
        show(error, false);
        pass.focus();
      });
    }

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (busy) return;
      const username = user.value.trim();
      const password = pass.value;
      if (!username || !password) {
        showError(NEED_BOTH);
        (username ? pass : user).focus();
        return;
      }
      show(error, false);
      show($("login-expired"), false);
      setBusy(true);
      let res;
      try {
        res = await request("POST", { username, password });
      } catch (_) {
        setBusy(false);
        showError(UNREACHABLE);
        return;
      }
      if (!res.ok || !(res.data.admin_session || res.data.archive_session)) {
        setBusy(false);
        showError(res.data.error || FAILED);
        pass.value = "";
        pass.focus();
        return;
      }
      if (!saveSessions(res.data)) {
        setBusy(false);
        showError(FAILED);
        return;
      }
      location.replace(safeNext(res.data.next));  // 換頁前維持「登入中…」
    });

    user.focus();
  }

  function showOff(text) {
    $("login-off").textContent = text;
    show($("login-off"), true);
  }

  // 「報名網站／Kibana」的網址照閘門設定（admin.site_url／admin.kibana_url）；只收 http(s):// 開頭的
  function applyLinks(links) {
    if (!links || typeof links !== "object") return;
    for (const [key, testid] of [["site", "link-site"], ["kibana", "link-kibana"]]) {
      const href = links[key];
      const a = document.querySelector(`[data-testid="${testid}"]`);
      if (a && typeof href === "string" && /^https?:\/\//i.test(href)) a.href = href;
    }
  }

  async function init() {
    let res;
    try {
      res = await request("GET");
    } catch (_) {
      res = null;
    }
    show($("login-loading"), false);
    if (res === null) showOff(UNREACHABLE);
    else if (!res.ok) showOff(res.data.error || FAILED);
    else if (res.data.enabled === true) {
      startForm();
      applyLinks(res.data.links);  // 連結在 tpl-demo 裡，表單放上去之後才找得到
    }
    else showOff(OFF);
  }

  init();
})();
