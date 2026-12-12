// 設定畫面、調閱頁共用：用帳號密碼登入（Demo 模式）後的分頁列，以及沒登入時的「用帳號密碼登入」連結。
// - 這個分頁的 sessionStorage 有 dlp_demo_user（登入頁存的 {role, username}）：把頂端列換成分頁列。
//   用存取碼登入的流程沒有這個 key，頂端列維持原樣。
// - 沒有 dlp_demo_user：問 GET /admin/login/api 是不是 Demo 模式，是而且這一頁的 session 是空的，
//   才顯示 [data-testid="demo-login-hint"]（元素的 data-session-key 寫這一頁用哪個 key）。
// - 主管只能開調閱頁：打開設定畫面就換到調閱頁。工程師打開調閱頁照舊由 archive.js 顯示「這個帳號不能調閱原文」。
// - 分頁列的「報名網站／Kibana」連結照 GET /admin/login/api 回的 links（閘門設定 admin.site_url／admin.kibana_url）。
// - 右上角「登出」：請閘門作廢這個分頁的 session，清掉登入資訊，回登入頁。
// 要在 admin.js／archive.js 之前載入：它們用 window.DLPNav 判斷角色、登入過期時導回登入頁。
// 純 JavaScript，不用框架；畫面文字一律用 textContent，不用 innerHTML。
"use strict";

(() => {
  const KEYS = { admin: "dlp_admin_session", archive: "archiveSession", user: "dlp_demo_user" };
  const ROLES = {
    manager: { label: "主管", avatar: "M", pages: ["archive"] },
    engineer: { label: "工程師", avatar: "E", pages: ["admin"] },
  };
  const PAGES = {
    admin: { href: "/admin", label: "設定" },
    archive: { href: "/admin/archive", label: "調閱原文" },
  };
  // 其他系統（Demo 用）：先用跟 docker-compose 埠一致的預設網址，再照閘門設定（admin.site_url／admin.kibana_url）換掉
  const LINKS = [
    { testid: "nav-link-site", href: "http://localhost:8000/", label: "報名網站" },
    { testid: "nav-link-kibana", href: "http://127.0.0.1:5601/", label: "Kibana" },
  ];
  const SVG = "http://www.w3.org/2000/svg";

  function user() {
    try {
      const data = JSON.parse(sessionStorage.getItem(KEYS.user) || "null");
      if (data && Object.hasOwn(ROLES, data.role) && typeof data.username === "string" && data.username) {
        return { role: data.role, username: data.username };
      }
    } catch (_) { /* 讀不到或不是 JSON：當成沒有用帳號密碼登入 */ }
    return null;
  }

  let leaving = false;  // 已經在換頁（換到角色的頁面、登出）：admin.js／archive.js 的錯誤不要再導去「登入已過期」

  function clearLogin() {
    try {
      for (const key of Object.values(KEYS)) sessionStorage.removeItem(key);
    } catch (_) { /* 清不掉也照樣回登入頁 */ }
  }

  // 登入過期（session 被閘門重開或逾時作廢）：清掉這個分頁的登入資訊，回登入頁並顯示「登入已過期」
  function expired() {
    if (leaving) return;
    clearLogin();
    location.replace("/admin/login?expired=1");
  }

  // 登出：先請閘門作廢 session（失敗也照樣登出），再清掉這個分頁的登入資訊
  async function logout() {
    leaving = true;
    const headers = {};
    const adminSid = sessionOf(KEYS.admin), archiveSid = sessionOf(KEYS.archive);
    if (adminSid) headers["X-Admin-Session"] = adminSid;
    if (archiveSid) headers["X-Archive-Session"] = archiveSid;
    try {
      await fetch("/admin/login/logout", { method: "POST", headers, credentials: "omit", cache: "no-store" });
    } catch (_) { /* 閘門連不上：session 留在閘門記憶體裡，閘門重開就失效 */ }
    clearLogin();
    location.replace("/admin/login");
  }

  function sessionOf(key) {
    try { return sessionStorage.getItem(key) || ""; } catch (_) { return ""; }
  }

  window.DLPNav = Object.freeze({ user, expired, leaving: () => leaving });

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

  function svg(paths, size, cls) {
    const node = document.createElementNS(SVG, "svg");
    for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", width: size, height: size, "aria-hidden": "true",
                                          focusable: "false", class: cls })) {
      if (v) node.setAttribute(k, v);
    }
    for (const attrs of paths) {
      const p = document.createElementNS(SVG, "path");
      for (const [k, v] of Object.entries(attrs)) p.setAttribute(k, v);
      node.append(p);
    }
    return node;
  }

  // 跟登入頁同一個盾牌
  const shield = () => svg([
    { d: "M12 2.2 4.5 5.1v5.7c0 4.9 3.2 9.3 7.5 10.9 4.3-1.6 7.5-6 7.5-10.9V5.1L12 2.2z", fill: "#2563eb" },
    { d: "M12 2.2v19.5c4.3-1.6 7.5-6 7.5-10.9V5.1L12 2.2z", fill: "#1d4ed8" },
    { d: "m8.6 12.1 2.4 2.4 4.5-4.6", fill: "none", stroke: "#fff", "stroke-width": "2", "stroke-linecap": "round",
      "stroke-linejoin": "round" },
  ], 22, "nav-shield");

  const currentPage = () => (location.pathname.replace(/\/+$/, "") === PAGES.archive.href ? "archive" : "admin");

  // ---- 分頁列 --------------------------------------------------------------------------
  function buildNav(me) {
    const header = document.querySelector("header.bar");
    if (!header) return;
    const role = ROLES[me.role];
    const here = currentPage();
    const aiStatus = header.querySelector('[data-testid="ai-status"]');  // 設定頁才有：搬過去，admin.js 才更新得到

    const tabs = role.pages.map((key) => el("a", {
      class: "nav-tab", testid: `nav-tab-${key}`, href: PAGES[key].href,
      "aria-current": key === here ? "page" : null, text: PAGES[key].label,
    }));
    const links = LINKS.map((l) => el("a", {
      class: "nav-ext", testid: l.testid, href: l.href, target: "_blank", rel: "noopener", title: "在新分頁開啟",
    }, el("span", { text: l.label }), el("span", { class: "nav-ext-arrow", "aria-hidden": "true", text: "↗" })));

    const who = `${role.label} ${me.username}`;
    const right = el("div", { class: "nav-right" },
      aiStatus,
      el("span", { class: "chip amber nav-demo", testid: "nav-demo", text: "Demo" }),
      el("span", { class: "nav-who", title: who },
        el("span", { class: "nav-avatar", testid: "nav-avatar", "aria-hidden": "true", text: role.avatar }),
        el("span", { class: "nav-user", testid: "nav-user", text: who })),
      logoutButton());

    header.replaceChildren(
      el("div", { class: "nav-brand" }, shield(), el("span", { text: "Log DLP" })),
      el("nav", { class: "nav-scroll", "aria-label": "頁面" },
        el("div", { class: "nav-tabs" }, tabs),
        el("div", { class: "nav-links" }, links)),
      right);
    header.classList.add("site-nav");
    header.dataset.testid = "site-nav";
  }

  // 問閘門設定的網址，換掉分頁列外部連結的 href；問不到就維持預設
  async function applyLinks() {
    let links = null;
    try {
      const r = await fetch("/admin/login/api", { credentials: "omit", cache: "no-store" });
      if (r.ok) links = (await r.json()).links;
    } catch (_) { /* 問不到就維持預設網址 */ }
    if (!links || typeof links !== "object") return;
    for (const [key, testid] of [["site", "nav-link-site"], ["kibana", "nav-link-kibana"]]) {
      const href = links[key];
      const a = document.querySelector(`[data-testid="${testid}"]`);
      if (a && typeof href === "string" && /^https?:\/\//i.test(href)) a.href = href;
    }
  }

  function logoutButton() {
    const button = el("button", { type: "button", class: "nav-logout", testid: "nav-logout", text: "登出" });
    button.addEventListener("click", () => {
      button.disabled = true;
      logout();
    });
    return button;
  }

  // ---- 「用帳號密碼登入」連結 ------------------------------------------------------------

  async function showLoginHint() {
    const hints = [...document.querySelectorAll('[data-testid="demo-login-hint"]')]
      .filter((h) => !sessionOf(h.dataset.sessionKey));
    if (!hints.length) return;
    let enabled = false;
    try {
      const r = await fetch("/admin/login/api", { credentials: "omit", cache: "no-store" });
      enabled = r.ok && (await r.json()).enabled === true;
    } catch (_) { /* 問不到就當成不是 Demo 模式 */ }
    if (!enabled) return;
    for (const h of hints) {
      if (!sessionOf(h.dataset.sessionKey)) h.hidden = false;  // 問的期間已登入（例如輸入存取碼）就不顯示
    }
  }

  const me = user();
  if (me && me.role === "manager" && currentPage() === "admin") {
    // 主管沒有設定畫面（遮罩規則交給工程師）：換到調閱頁，不顯示這一頁
    leaving = true;
    document.documentElement.hidden = true;
    location.replace(PAGES[ROLES[me.role].pages[0]].href);
  } else if (me) {
    buildNav(me);
    applyLinks();
  }
  else showLoginHint();
})();
