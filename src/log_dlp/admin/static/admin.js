// Log DLP 設定畫面：主畫面清單、編輯、暫停／刪除、修改紀錄與回復。
// 純 JavaScript，不用框架。設定與使用者打的字一律用 textContent 放進畫面，不用 innerHTML。
"use strict";

(() => {
  // ---- 前端固定的用語 ------------------------------------------------------------------
  // 遮法的寫法由閘門提供（state.action_labels）：假名化依閘門有沒有讀到金鑰而不同
  const ACTION_ORDER = ["mask", "hmac", "keep_last4", "drop", "mask_phone", "mask_email", "report", "keep_ends"];
  const actionLabel = (action) => S.state.action_labels[action];
  const PREFIX_HINT = "例如 NHI_，只能用大寫英文、數字、底線，以底線結尾";
  const PREFIX_MAX = 12;
  const HMAC_OFF_NOTE = "假名化未啟用：閘門讀不到金鑰，目前以整段遮掉代替";
  const LOOKUP_HINT = "到 Kibana 的 Discover 搜尋這個代號，就能看到這個人的操作紀錄";
  const OFF_LABEL = "不遮";
  // 內建類型的預設遮法：「只記錄不遮」只給原本就是只記錄的類型
  const BUILTIN_DEFAULTS = {
    tw_id: "hmac", arc_id: "hmac", phone: "mask_phone", email: "mask_email", card_number: "keep_last4",
    cvv: "drop", password: "drop", api_key: "drop", jwt: "drop", ip: "report", ubn: "report",
  };
  // 祕密類型不能假名化（與 admin/view.py 的 SECRET_TYPES 相同）：相同的密碼會換成相同的代號
  const SECRET_TYPES = new Set(["password", "cvv", "api_key", "jwt"]);
  // 看號碼前面寫的字，只支援這四類
  const CONTEXT_TYPES = [["tw_id", "身分證"], ["arc_id", "居留證"], ["card_number", "信用卡號"], ["phone", "手機"]];
  const KEEP_ENDS_MAX = 50;
  const NOT_MASK_SAMPLE = "A123456789";
  const FAILED = "處理失敗，請再試一次";
  const UNREACHABLE = "連不上閘門，請確認閘門有在執行，再重新整理";
  const HISTORY_SHOWN = 10;

  // ---- 存取碼換到的 session ------------------------------------------------------------
  // 從本機以外打開時，閘門把 session 放在網址片段（#s=…）導回來：存進這個分頁的 sessionStorage
  // （依網址的埠隔開，同一台電腦別的埠的網站讀不到），再把片段從網址列拿掉；每個 API 請求都帶上。
  const SESSION_KEY = "dlp_admin_session";
  const SESSION = (() => {
    const m = /^#s=([A-Za-z0-9_-]+)$/.exec(location.hash);
    if (m) {
      try { sessionStorage.setItem(SESSION_KEY, m[1]); } catch (_) { /* 存不了就只用這次 */ }
      history.replaceState(null, "", location.pathname + location.search);
      return m[1];
    }
    try { return sessionStorage.getItem(SESSION_KEY) || ""; } catch (_) { return ""; }
  })();

  const MASK_GROUPS = [
    { key: "type", title: "號碼類型" },
    { key: "sensitive_hint", title: "前面寫了這些詞（或欄位名稱是這個詞）也照遮", add: true },
  ];
  // ① 只管會看前面寫的字的四類（CONTEXT_TYPES）；③ 整個欄位跳過，什麼都不遮
  const NOT_MASK_GROUPS = [
    { key: "hint", title: "① 號碼前面寫了這些詞，或欄位名稱是這些詞 → 不遮（只管身分證、居留證、信用卡號、手機；Email、密碼等照遮）",
      add: true },
    { key: "value", title: "② 只有這一個號碼不要遮", add: true },
    { key: "field", title: "③ 整個欄位都不檢查（追蹤用的編號）", warn: "⚠ 欄位裡就算真的有個資，連 Email、密碼也不會遮",
      add: true },
  ];
  // 「不要遮」的詞分成英文（多半是欄位名稱）與中文（多半寫在號碼前面）兩組
  const NM_GROUPS = {
    "nm-field": { label: "欄位名稱", note: "欄位名稱是這些詞（或號碼前面寫了這些詞）→ 身分證、居留證、信用卡號、手機不遮" },
    "nm-word": { label: "中文詞", note: "號碼前面寫了這些詞（或欄位名稱是這些詞）→ 身分證、居留證、信用卡號、手機不遮" },
  };
  const notMaskGroupOf = (word) => (/^[\x00-\x7f]*$/.test(word) ? "nm-field" : "nm-word");

  const S = { state: null, history: null, tab: "mask", search: "", showAllHistory: false, changes: {}, lookupView: null,
              panel: null,  // panel：{ node, at: "top" | "group:<key>" | "row:<id>" }
              openHintGroups: new Set() };  // 展開的提示詞類型（預設全部收合；存檔、重畫後保留）

  // ---- 小工具 --------------------------------------------------------------------------
  function el(tag, props = {}, ...kids) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "testid") node.dataset.testid = value;
      else if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else if (key in node) node[key] = value;
      else node.setAttribute(key, value === true ? "" : value);
    }
    for (const kid of kids.flat()) {
      if (kid !== null && kid !== undefined && kid !== false) node.append(kid);  // 字串一律成為文字節點
    }
    return node;
  }

  // 打號碼的欄位不做拼字檢查（加強版拼字檢查會把打的字送到外部服務）。
  // 要用屬性 spellcheck="false"：el() 會跳過 false，而 spellcheck 屬性設成字串 "false" 會被當成 true
  function noSpellcheck(input) {
    input.setAttribute("spellcheck", "false");
    return input;
  }

  const $ = (sel) => document.querySelector(sel);
  const byTestId = (id) => document.querySelector(`[data-testid="${CSS.escape(id)}"]`);

  function shortTime(iso) {
    const m = /^\d{4}-(\d\d)-(\d\d)T(\d\d):(\d\d)/.exec(iso || "");
    return m ? `${m[1]}/${m[2]} ${m[3]}:${m[4]}` : "";
  }

  class ApiError extends Error {
    constructor(message, data, status = 0) { super(message); this.data = data || {}; this.status = status; }
  }

  async function api(method, url, body) {
    const opts = { method, headers: {}, credentials: "omit", cache: "no-store" };
    if (SESSION) opts.headers["X-Admin-Session"] = SESSION;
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
      // 用帳號密碼登入（Demo 模式）的 session 不能用了（開頁時或用到一半）：回登入頁顯示「登入已過期」。
      // 用存取碼打開的沒有 dlp_demo_user，照舊顯示原本的錯誤
      const expired = (res.status === 401 || res.status === 403) && window.DLPNav && window.DLPNav.user();
      if (expired) window.DLPNav.expired();
      const err = new ApiError(data && typeof data.error === "string" ? data.error : FAILED, data, res.status);
      err.expired = Boolean(expired);
      throw err;
    }
    return data;
  }

  let toastTimer = null;
  function toast(message, ok = false) {
    const box = byTestId("toast");
    box.textContent = message;
    box.classList.toggle("ok", ok);
    box.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { box.hidden = true; }, ok ? 4000 : 10000);
  }

  // ---- 確認視窗 ------------------------------------------------------------------------
  function confirmDialog({ title, body, confirmText, testid = "dialog-confirm", confirmTestid = "btn-confirm" }) {
    return new Promise((resolve) => {
      const overlay = el("div", { class: "overlay" });
      const close = (answer) => {
        document.removeEventListener("keydown", onKey);
        overlay.remove();
        resolve(answer);
      };
      const onKey = (e) => { if (e.key === "Escape") close(false); };
      const ok = el("button", { type: "button", class: "btn red", testid: confirmTestid, text: confirmText,
                                onclick: () => close(true) });
      const cancel = el("button", { type: "button", class: "btn ghost", testid: "btn-cancel", text: "取消",
                                    onclick: () => close(false) });
      overlay.append(el("div", { class: "dialog", role: "dialog", "aria-modal": "true", testid },
        el("h3", { text: title }),
        body,
        el("div", { class: "actions" }, ok, cancel)));
      document.addEventListener("keydown", onKey);
      document.body.append(overlay);
      // 這些視窗都是會露出個資或送出資料的動作：焦點放在「取消」，連按 Enter 不會直接確認
      cancel.focus();
    });
  }

  // 遮得比較少的改動：例子在新設定下若跟原本一樣就是原樣出現，否則照實寫出會變成什麼
  function changeExample(ch) {
    if (!ch.after || ch.after === ch.example) return [ch.example, " 會原樣出現在 log"];
    return [ch.example, " 會變成 ", ch.after, "（遮得比現在少）"];
  }

  function changeList(changes) {
    if (!changes.length) return el("p", { class: "muted", text: "跟現在比，遮罩結果沒有差別。" });
    return el("div", { class: "changes" }, changes.map((ch) => el("div", { class: ch.exposes ? "change exposes" : "change" },
      ch.exposes ? "✕ " : "✓ ", ch.text,
      ch.exposes && ch.example ? el("span", { class: "ex" }, ...changeExample(ch)) : null,
      ch.exposes && !ch.example ? el("span", { class: "ex", text: "（符合的號碼會原樣出現在 log）" }) : null)));
  }

  // ---- 載入與存檔 ----------------------------------------------------------------------
  async function loadHistory() {
    try {
      S.history = (await api("GET", "/admin/api/history")).versions;
    } catch (e) {
      toast(e.message);
    }
    render();
  }

  function saved(state, message) {
    S.state = state;
    S.history = null;
    S.changes = {};
    render();
    loadHistory();
    const v = state.version;
    toast(v ? `${message}（第 ${v.number} 版）` : message, true);
  }

  // 設定被別處改過（409）：提示之外，重新讀取清單與版本，下一次改動才會用到最新的設定
  async function reloadAfterConflict(e) {
    if (e.status !== 409) return;
    closePanel();
    try {
      S.state = await api("GET", "/admin/api/state");
    } catch (_) {
      return;
    }
    S.history = null;
    S.changes = {};
    render();
    loadHistory();
  }

  async function guarded(request) {
    try {
      return await request();
    } catch (e) {
      await reloadAfterConflict(e);
      throw e;
    }
  }

  async function applyOp(op) {
    // 剛加的詞要看得到：存檔後展開它所在的那一組
    if (op.op === "add_hint") S.openHintGroups.add(op.kind === "sensitive" ? op.type : notMaskGroupOf(op.word));
    saved(await guarded(() => api("POST", "/admin/api/apply", { op, etag: S.state.etag })), "已儲存並套用");
  }

  // ---- 每一列的操作 --------------------------------------------------------------------
  const isBuiltin = (row) => row.source === "builtin";
  const builtinType = (row) => row.id.slice("type:".length);
  const customName = (row) => row.id.slice("custom:".length);
  const MASKING_GROUPS = new Set(["type", "sensitive_hint"]);

  function opFor(kind, row) {
    const d = row.detail || {};
    switch (row.group) {
      case "type":
        return isBuiltin(row) ? { op: `${kind}_builtin`, type: builtinType(row) } : { op: "delete_custom", name: customName(row) };
      case "sensitive_hint":
      case "hint":
        return kind === "delete" ? { op: "delete_hint", kind: d.kind, word: d.word } : { op: `${kind}_hint`, word: d.word };
      case "field":
        return { op: `${kind}_allow_field`, field: d.field };
      case "value":
        return { op: "delete_allow_value", value: d.value };
      default:
        return null;
    }
  }

  // 看得到原本號碼的幾個字：遮後文字（拿掉 [類型] 這類標記）與遮前的英數字，最長共同子序列的長度。
  // 用來判斷改動後是不是露出更多，部分遮罩（例如 41** **** **11 1111）也算得出來。
  function visibleCount(before, text) {
    const a = [...before].filter((c) => /[\p{L}\p{N}]/u.test(c));
    const b = [...text.replace(/\[[^\]]*\]/g, "")].filter((c) => /[\p{L}\p{N}]/u.test(c));
    let prev = new Array(b.length + 1).fill(0);
    for (const ca of a) {
      const cur = [0];
      for (let j = 1; j <= b.length; j++) cur[j] = ca === b[j - 1] ? prev[j - 1] + 1 : Math.max(prev[j], cur[j - 1]);
      prev = cur;
    }
    return prev[b.length];
  }

  // 現在看得到幾個字：假名化的代號不含原號碼（代號裡的英數字跟原號碼湊巧相同不算露出）
  const visibleNow = (action, before, text) => (action === "hmac" ? 0 : visibleCount(before, text));

  async function changeRow(kind, row) {
    const op = opFor(kind, row);
    const verb = { pause: "暫停", resume: "恢復", delete: "刪除" }[kind];
    const hasExample = !(row.group === "type" && !isBuiltin(row) && row.after === "");
    let result = null;
    if (hasExample) {
      try {
        result = (await api("POST", "/admin/api/trial", { text: row.before, op })).redacted;
      } catch (e) {
        toast(e.message);
        return;
      }
    }
    // 暫停中的列現在是原樣；恢復後回到原本的遮法（假名化的代號不算露出）
    const shown = result === null ? 0 : visibleNow(kind === "resume" ? row.action : null, row.before, result);
    const shownNow = visibleNow(row.paused ? null : row.action, row.before, row.after);
    const exposes = result === null ? MASKING_GROUPS.has(row.group) : shown > shownNow;
    const fullyShown = result === null ? exposes : result === row.before && row.after !== row.before;
    // 恢復通常是回到遮罩；只有會讓號碼原樣出現時才先確認
    if (kind === "resume" && !exposes) {
      await runApply(op);
      return;
    }
    const subject = row.group === "type" ? `「${row.label}」` : `：${row.label}`;
    let message;
    if (fullyShown) {
      message = row.group === "type"
        ? `${verb}後，${row.label}會原樣出現在 log 裡，不再遮罩。`
        : `${verb}後，像下面這樣寫的號碼會原樣出現在 log 裡，不再遮罩。`;
    } else if (exposes) {
      message = `${verb}後，結果會變成下面這樣，看得到的號碼比現在多。`;
    } else if (result !== null && result !== row.after && shown < shownNow) {
      message = `${verb}後，結果會變成下面這樣，遮掉的比現在多。`;
    } else if (result !== null && result !== row.after) {
      message = `${verb}後，結果會變成下面這樣。`;
    } else {
      message = `${verb}後，下面這個例子的結果不變。`;
    }
    const note = { pause: "之後可以按「恢復」回來。", resume: "", delete: "刪錯了可以到「修改紀錄」回到上一版。" }[kind];
    const ok = await confirmDialog({
      title: `⚠ 確定${verb}${subject}？`,
      body: [
        el("p", { class: exposes ? "exposes" : "", testid: "confirm-message", text: message }),
        result === null ? null : el("div", { class: "diff" },
          el("div", { class: "old" }, "現在：", row.after),
          el("div", { class: exposes ? "new exposes" : "new" }, `${verb}後：`, result)),
        linkedWords(kind, row),
        note ? el("p", { class: "muted", text: note }) : null,
      ],
      confirmText: `確定${verb}`,
    });
    if (ok) await runApply(op);
  }

  // 刪除自訂類型時，指向它的提示詞會一起刪掉，先列出來。
  // 舊設定檔可能有同名規則：還有同名規則留下時後端不刪詞，這裡也不列
  function linkedWords(kind, row) {
    if (kind !== "delete" || row.group !== "type" || isBuiltin(row)) return null;
    if (S.state.mask.filter((r) => r.id === row.id).length > 1) return null;
    const words = S.state.mask.filter((r) => r.group === "sensitive_hint" && r.detail.type === customName(row))
      .map((r) => r.detail.word);
    return words.length ? el("p", { testid: "confirm-words", text: `會一起刪除這些詞：${words.join("、")}` }) : null;
  }

  async function runApply(op) {
    try {
      await applyOp(op);
    } catch (e) {
      toast(e.message);
    }
  }

  function rowActions(row) {
    const btn = (kind, text, cls, onclick) =>
      el("button", { type: "button", class: `link ${cls}`, testid: `btn-${kind}-${row.id}`, text, onclick });
    const pause = () => btn("pause", "暫停", "quiet", () => changeRow("pause", row));
    const resume = () => btn("resume", "恢復", "", () => changeRow("resume", row));
    const del = () => btn("delete", "刪除", "del", () => changeRow("delete", row));
    const out = [];
    if (row.group === "type") {
      if (row.paused) out.push(resume());
      else {
        out.push(btn("edit", "編輯", "", () => openEdit(row)));
        if (isBuiltin(row)) out.push(pause());
      }
      if (!isBuiltin(row)) out.push(del());
    } else if (row.group === "value") {
      out.push(del());
    } else {
      // 內建的只能暫停；自己加的只能刪除（手動把自己加的欄位寫成暫停時，仍可恢復）
      if (isBuiltin(row)) out.push(row.paused ? resume() : pause());
      else {
        if (row.paused) out.push(resume());
        out.push(del());
      }
    }
    return out;
  }

  // ---- 規則表格 ------------------------------------------------------------------------
  // 分組裡的列只寫詞本身（類型與說明已經寫在分組標題與說明列）
  function shortLabel(row) {
    if (row.group === "sensitive_hint") return row.detail.words.join("、");
    if (row.group === "hint") return row.detail.word;
    return row.label;
  }

  function ruleRow(row, sub) {
    const sameAsBefore = row.after === row.before;
    const cls = [row.paused ? "paused" : "", sub ? "sub" : ""].filter(Boolean).join(" ");
    return el("tr", { testid: `row-${row.id}`, class: cls },
      el("td", {}, sub ? shortLabel(row) : row.label, row.paused ? el("span", { class: "chip paused", text: "已暫停" }) : null),
      el("td", {}, el("code", { class: "before", text: row.before })),
      el("td", { class: "arr", text: "→" }),
      el("td", {}, row.after === ""
        ? el("span", { class: "after muted", text: "" })
        : el("code", { class: sameAsBefore && !row.paused ? "after same" : "after", text: row.after })),
      el("td", {}, isBuiltin(row) ? el("span", { class: "chip gray", text: "內建" }) : el("span", { class: "chip blue", text: "自訂" })),
      el("td", { class: "act" }, rowActions(row)));
  }

  function ruleTable(groups, rows) {
    const head = ["說明", "遮前", "", "遮後", "來源", "操作"];
    const cols = head.length;
    const body = el("tbody");
    for (const g of groups) {
      const items = rows.filter((r) => r.group === g.key);
      if (S.search && !items.length) continue;
      body.append(el("tr", { class: "grp", testid: `group-${g.key}` },
        el("td", { colSpan: cols }, g.title, g.warn ? el("span", { class: "warn-text" }, "　", g.warn) : null,
          g.add ? el("span", { class: "grp-tools" },
            el("button", { type: "button", class: "link", testid: `btn-add-inline-${g.key}`, text: "＋ 新增",
                           onclick: () => openInlineAdd(g.key) })) : null)));
      panelRow(`group:${g.key}`, cols, body);
      if (!items.length) body.append(el("tr", {}, el("td", { colSpan: cols, class: "muted", text: "（目前沒有）" })));
      const appendRows = (list, sub) => {
        for (const r of list) {
          body.append(ruleRow(r, sub));
          panelRow(`row:${r.id}`, cols, body);
        }
      };
      const sub = g.key === "sensitive_hint" ? hintsByType(items) : g.key === "hint" ? hintsByLanguage(items) : null;
      if (sub) {
        for (const [key, list] of sub) {
          const open = S.openHintGroups.has(key) || Boolean(S.search.trim());  // 搜尋時直接展開看結果
          body.append(hintGroupRow(key, list, open, cols));
          if (open) {
            body.append(el("tr", { class: "subnote", testid: `hint-note-${key}` },
              el("td", { colSpan: cols, text: hintNote(key, list) })));
            appendRows(list, true);
          }
        }
      } else {
        appendRows(items);
      }
    }
    return el("div", { class: "table-wrap" },
      el("table", { class: "t" }, el("thead", {}, el("tr", {}, head.map((h) => el("th", { text: h })))), body));
  }

  // 提示詞依類型分組（後端已照類型順序排好）；沒有詞的類型不會出現
  function hintsByType(items) {
    const groups = new Map();
    for (const r of items) {
      const type = r.detail.type;
      if (!groups.has(type)) groups.set(type, []);
      groups.get(type).push(r);
    }
    return groups;
  }

  function hintsByLanguage(items) {
    const groups = new Map(Object.keys(NM_GROUPS).map((k) => [k, []]));
    for (const r of items) groups.get(notMaskGroupOf(r.detail.word)).push(r);
    for (const [k, list] of groups) if (!list.length) groups.delete(k);
    return groups;
  }

  function hintTitle(key, list) {
    return NM_GROUPS[key] ? NM_GROUPS[key].label : list[0].detail.type_label;
  }

  function hintNote(key, list) {
    if (NM_GROUPS[key]) return NM_GROUPS[key].note;
    const d = list[0].detail;
    return d.mode === "typo"
      ? `這些詞寫在號碼前面，或欄位名稱是這些詞 → 當成${d.type_label}遮，打錯一碼也遮`
      : `欄位名稱是這些詞 → 整個值照「${d.type_label}」的遮法處理；長相不符合時整段遮掉`;
  }

  const HINT_PREVIEW = 3;

  function toggleHintGroup(type) {
    if (S.openHintGroups.has(type)) S.openHintGroups.delete(type);
    else S.openHintGroups.add(type);
    render();
    const row = byTestId(`hint-group-${type}`);
    if (row) row.focus();
  }

  function hintGroupRow(type, list, open, cols) {
    // 收合時列出前幾個詞；展開後詞都在下面，標題只留類型
    const head = open ? hintTitle(type, list) : `${hintTitle(type, list)}：`;
    const words = [];
    if (!open) {
      list.slice(0, HINT_PREVIEW).forEach((r, i) => {
        if (i) words.push("、");
        words.push(el("span", { class: r.paused ? "paused-word" : "", text: r.detail.word }));
      });
      if (list.length > HINT_PREVIEW) words.push("…");
    }
    const onkeydown = (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggleHintGroup(type);
      }
    };
    return el("tr", { class: open ? "subgrp open" : "subgrp", testid: `hint-group-${type}`, role: "button", tabindex: "0",
                      "aria-expanded": open ? "true" : "false", onclick: () => toggleHintGroup(type), onkeydown },
      el("td", { colSpan: cols },
        el("span", { class: "caret", "aria-hidden": "true", text: open ? "▾" : "▸" }), " ", head, words,
        el("span", { class: "muted", text: `　共 ${list.length} 個詞` })));
  }

  function renderMask() {
    return ruleTable(MASK_GROUPS, S.state.mask);
  }

  function matches(row, q) {
    const needle = q.toLowerCase();
    return row.label.toLowerCase().includes(needle) || row.before.toLowerCase().includes(needle);
  }

  function renderNotMask() {
    const holder = el("div");
    const fill = () => {
      const q = S.search.trim();
      const rows = q ? S.state.not_mask.filter((r) => matches(r, q)) : S.state.not_mask;
      holder.replaceChildren(ruleTable(NOT_MASK_GROUPS, rows));
    };
    const input = el("input", { type: "search", testid: "input-search", value: S.search,
                                placeholder: "找一個詞，例如「訂單」", "aria-label": "搜尋不要遮的規則",
                                oninput: (e) => { S.search = e.target.value; fill(); } });
    fill();
    return el("div", {}, el("div", { class: "search" }, input), holder,
      el("p", { class: "muted", text: "已暫停的列顯示成灰色，遮後欄位顯示暫停後的樣子，按「恢復」就回來。" }));
  }

  // ---- 修改紀錄 ------------------------------------------------------------------------
  const SOURCE_CHIPS = { manual: ["手動", "chip amber"], initial: ["最初", "chip gray"] };

  function revertNote(v) {
    const m = /^回到第 (\d+) 版$/.exec(v.summary);
    if (v.source !== "revert" || !m) return null;
    const first = Number(m[1]) + 1;
    const last = v.number - 1;
    if (first > last) return null;
    const range = first === last ? `第 ${first} 版` : `第 ${first}～${last} 版`;
    return el("span", { class: "muted", text: `（取消${range}的改動）` });
  }

  async function toggleChanges(n) {
    if (S.changes[n]) {
      delete S.changes[n];
      render();
      return;
    }
    try {
      S.changes[n] = (await api("GET", `/admin/api/history/${n}/changes`)).changes;
    } catch (e) {
      toast(e.message);
    }
    render();
  }

  function renderHistory() {
    const versions = S.history;
    if (versions === null) return el("p", { class: "muted", text: "讀取中…" });
    const top = el("div", { class: "history-top" },
      el("span", { class: "muted", text: "剛剛改壞了？一鍵回到上一版，回錯了也能再回來。" }),
      versions.length >= 2 ? el("button", { type: "button", class: "btn warn", testid: "btn-revert-prev",
                                            text: `↩ 回到上一版（第 ${versions[1].number} 版）`,
                                            onclick: () => revertTo(versions[1].number) }) : null);
    if (!versions.length) {
      return el("div", {}, top, el("p", { class: "muted", text: "還沒有修改紀錄；第一次儲存時，會先把目前的設定記成第 1 版。" }));
    }
    const shown = S.showAllHistory ? versions : versions.slice(0, HISTORY_SHOWN);
    const body = el("tbody");
    shown.forEach((v, i) => {
      const [chipText, chipClass] = SOURCE_CHIPS[v.source] || ["畫面", "chip gray"];
      body.append(el("tr", { testid: `history-row-${v.number}`, class: i === 0 ? "cur" : "" },
        el("td", {}, i === 0 ? el("b", { text: String(v.number) }) : String(v.number)),
        el("td", { text: shortTime(v.time) }),
        el("td", {}, v.summary, " ", revertNote(v),
          v.source === "manual" ? el("button", { type: "button", class: "link quiet", testid: `btn-history-changes-${v.number}`,
                                                 text: S.changes[v.number] ? "收起" : "看改了哪裡",
                                                 onclick: () => toggleChanges(v.number) }) : null),
        el("td", {}, el("span", { class: chipClass, text: chipText })),
        el("td", {}, i === 0 ? el("span", { class: "chip", text: "目前" })
          : el("button", { type: "button", class: "link", testid: `btn-revert-${v.number}`, text: "回到這版",
                           onclick: () => revertTo(v.number) }))));
      if (S.changes[v.number]) {
        body.append(el("tr", { class: "changes-row", testid: `history-changes-${v.number}` },
          el("td", { colSpan: 5 }, el("p", { class: "muted", text: "跟前一版比，這一版改了：" }), changeList(S.changes[v.number]))));
      }
    });
    if (versions.length > shown.length) {
      body.append(el("tr", {}, el("td", { colSpan: 5, class: "muted" }, `…更早的 ${versions.length - shown.length} 版　`,
        el("button", { type: "button", class: "link", text: "顯示全部",
                       onclick: () => { S.showAllHistory = true; render(); } }))));
    }
    const table = el("div", { class: "table-wrap" }, el("table", { class: "t" },
      el("thead", {}, el("tr", {}, ["版本", "時間", "改了什麼", "怎麼改的", ""].map((h) => el("th", { text: h })))), body));
    return el("div", {}, top, table,
      el("p", { class: "muted", text: "「手動」表示有人直接改了設定檔，閘門在下次儲存前自動補記一版，手動的修改不會從紀錄裡消失。" }));
  }

  async function revertTo(n) {
    let changes;
    try {
      changes = (await api("POST", "/admin/api/revert/preview", { number: n })).changes;
    } catch (e) {
      toast(e.message);
      return;
    }
    const cur = S.state.version ? S.state.version.number : null;
    const ok = await confirmDialog({
      title: `↩ 回到第 ${n} 版？`,
      body: [
        el("p", { text: "跟現在比，會有這些變化：" }),
        changeList(changes),
        el("p", { class: "muted", text: cur === null ? "回復後會存成新的一版。"
          : `回復後會存成新的一版；回錯了，在紀錄裡回到第 ${cur} 版就好。` }),
      ],
      confirmText: `確定回到第 ${n} 版`,
    });
    if (!ok) return;
    try {
      saved(await guarded(() => api("POST", "/admin/api/revert", { number: n, etag: S.state.etag })), `已回到第 ${n} 版`);
    } catch (e) {
      toast(e.message);
    }
  }

  // ---- 面板（編輯、新增一個詞或欄位）-----------------------------------------------------
  // 表單開在原地：新增規則的流程在規則表上方（"top"），新增一個詞在該組標題列下（"group:<key>"），
  // 編輯在那一列下（"row:<id>"）。重畫時沿用同一個 node，已經打的字不會不見。
  function closePanel() {
    S.panel = null;
    render();
  }

  function showPanel(node, at) {
    S.panel = { node, at };
    render();
    const first = [...node.querySelectorAll("input, select, textarea")].find((i) => i.offsetParent !== null);
    if (first) first.focus();
    node.scrollIntoView({ block: "nearest" });
  }

  // 表單開在這個位置時，在表格接著放一列裝表單
  function panelRow(at, cols, body) {
    if (S.panel && S.panel.at === at) {
      body.append(el("tr", { class: "panel-row", testid: "panel-row" }, el("td", { colSpan: cols }, S.panel.node)));
    }
  }

  function formRow(label, ...content) {
    return el("tr", {}, el("td", { text: label }), el("td", {}, content));
  }

  function lines(text) {
    return text.split("\n").map((s) => s.trim()).filter(Boolean);
  }

  function actionChoices(row) {
    const builtin = isBuiltin(row);
    const type = builtin ? builtinType(row) : null;
    const allowed = new Set(["mask", "keep_last4", "drop", "keep_ends"]);
    if (!SECRET_TYPES.has(type)) allowed.add("hmac");
    if (type === "phone") allowed.add("mask_phone");
    if (type === "email") allowed.add("mask_email");
    if (builtin && BUILTIN_DEFAULTS[type] === "report") allowed.add("report");
    // 目前的設定照實列出（包括設定檔裡已經寫成假名化的祕密類型）；自訂號碼沒有手機、Email 格式可用
    if (row.action in S.state.action_labels && (builtin || !["mask_phone", "mask_email"].includes(row.action))) {
      allowed.add(row.action);
    }
    const out = ACTION_ORDER.filter((a) => allowed.has(a)).map((a) => [a, actionLabel(a)]);
    if (row.action === "off") out.unshift(["off", OFF_LABEL]);
    return out;
  }

  // 「自訂」遮法的三個欄位（保留前幾碼、後幾碼、遮蓋字元）；read() 回傳 { front, back, char } 或 { error }
  function keepEndsInputs(ends) {
    const front = el("input", { type: "number", class: "num", testid: "input-front", min: 0, max: KEEP_ENDS_MAX,
                                value: String(ends.front ?? 2), "aria-label": "保留前幾碼" });
    const back = el("input", { type: "number", class: "num", testid: "input-back", min: 0, max: KEEP_ENDS_MAX,
                               value: String(ends.back ?? 2), "aria-label": "保留後幾碼" });
    const char = el("input", { type: "text", class: "num", testid: "input-char", maxLength: 2, value: ends.char ?? "*",
                               "aria-label": "遮蓋字元" });
    const box = el("div", { class: "custom-ends" },
      "保留前 ", front, " 碼、後 ", back, " 碼，中間用 ", char, " 蓋掉",
      el("br"), el("span", { class: "muted", text: "空白、- 這類分隔符號照原樣保留" }));
    const read = () => {
      const nums = [front.value.trim(), back.value.trim()];
      if (!nums.every((v) => /^\d+$/.test(v) && Number(v) <= KEEP_ENDS_MAX)) {
        return { error: `保留的碼數請填 0 到 ${KEEP_ENDS_MAX} 的整數` };
      }
      if ([...char.value].length !== 1) return { error: "遮蓋字元請填一個字" };
      return { front: Number(nums[0]), back: Number(nums[1]), char: char.value };
    };
    return { inputs: [front, back, char], box, read };
  }

  // 自訂號碼選「假名化」時的前綴欄位；格式由閘門檢查，錯了回白話訊息
  function prefixInput(value) {
    const input = noSpellcheck(el("input", { type: "text", class: "prefix", testid: "input-prefix", value: value || "",
                                             maxLength: PREFIX_MAX, autocomplete: "off", placeholder: "NHI_",
                                             "aria-label": "代號開頭（前綴）" }));
    const box = el("div", { class: "custom-ends" }, "代號開頭（前綴）：", input,
      el("br"), el("span", { class: "muted", text: PREFIX_HINT }));
    return { input, box };
  }

  function openEdit(row) {
    const builtin = isBuiltin(row);
    const d = row.detail || {};
    let description = d.description || "";

    const select = el("select", { testid: "select-action", "aria-label": "遮成什麼樣子" },
      actionChoices(row).map(([value, label]) => el("option", { value, text: label })));
    if ([...select.options].some((o) => o.value === row.action)) select.value = row.action;
    const ends = keepEndsInputs(d);
    const endsBox = ends.box;
    // 內建類型用固定前綴；自訂號碼要自己填
    const prefix = builtin ? null : prefixInput(d.prefix);
    const recodeWarn = el("p", { class: "warn-text", testid: "warn-rename-hmac", hidden: true });
    const previewBefore = el("code", { testid: "preview-before", text: row.before });
    const previewAfter = el("code", { testid: "preview-after", text: row.after });
    const previewMsg = el("span", { class: "muted" });
    const problems = el("ul", { class: "problems", testid: "edit-problems" });

    const rows = [];
    let nameInput, patternInput, fieldInput, examplesInput, countersInput, descText;
    if (!builtin) {
      nameInput = el("input", { type: "text", testid: "edit-name", value: row.label, "aria-label": "名稱" });
      rows.push(formRow("名稱", nameInput));
      examplesInput = el("textarea", { testid: "edit-examples", value: (d.examples || []).join("\n"),
                                       "aria-label": "要遮的例子" });
      countersInput = el("textarea", { testid: "edit-counter-examples", value: (d.counter_examples || []).join("\n"),
                                       "aria-label": "不該遮的例子" });
      const fakeNote = el("span", { class: "muted", text: "一行一個；請用假號碼，這些例子會存進設定" });
      if (d.field) {
        fieldInput = el("input", { type: "text", testid: "edit-field", value: d.field, "aria-label": "欄位名稱" });
        rows.push(formRow("怎麼認出這種號碼", "欄位名稱是 ", fieldInput, " 的值都要遮"));
      } else {
        descText = el("span", { testid: "edit-description", text: description || "（沒有說明）" });
        patternInput = el("input", { type: "text", testid: "edit-pattern", value: d.pattern || "", hidden: true,
                                     "aria-label": "正規表示式" });
        const reinfer = el("button", { type: "button", class: "link", testid: "btn-reinfer", text: "給新的例子重新認",
          onclick: async () => {
            try {
              const r = await api("POST", "/admin/api/infer", { examples: lines(examplesInput.value) });
              patternInput.value = r.pattern;
              description = r.description;
              descText.textContent = description;
              schedulePreview();
            } catch (e) {
              toast(e.message);
            }
          } });
        const advanced = el("button", { type: "button", class: "link quiet", text: "進階：直接改正規表示式",
          onclick: () => { patternInput.hidden = !patternInput.hidden; } });
        rows.push(formRow("怎麼認出這種號碼", descText, el("br"), reinfer, advanced, el("br"), patternInput));
      }
      rows.push(formRow("要遮的例子", examplesInput, el("br"), fakeNote));
      rows.push(formRow("不該遮的例子", countersInput));
    }
    rows.push(formRow("遮成什麼樣子", select, endsBox, prefix ? prefix.box : null, recodeWarn));
    rows.push(formRow("之前 → 之後", el("span", { class: "pv" }, previewBefore, "　→　", previewAfter), " ", previewMsg));

    function previewText() {
      if (builtin) return row.before;
      const first = lines(examplesInput.value)[0];
      if (!first) return null;
      const field = fieldInput ? fieldInput.value.trim() : "";
      return field ? `${field}=${first}` : first;
    }

    function buildOp() {
      const action = select.value;
      let op;
      if (builtin) {
        op = { op: "set_builtin", type: builtinType(row), action };
      } else {
        op = { op: "update_custom", old_name: customName(row), name: nameInput.value.trim(), action,
               description, examples: lines(examplesInput.value), counter_examples: lines(countersInput.value) };
        if (fieldInput) op.field = fieldInput.value.trim();
        else op.pattern = patternInput.value;
        if (action === "hmac") op.prefix = prefix.input.value.trim();
      }
      if (action === "keep_ends") {
        const read = ends.read();
        if (read.error) return read;
        Object.assign(op, read);
      }
      return { op };
    }

    let seq = 0;
    let timer = null;
    function schedulePreview() {
      clearTimeout(timer);
      timer = setTimeout(runPreview, 150);
    }
    async function runPreview() {
      const mine = ++seq;
      const built = buildOp();
      const text = previewText();
      previewBefore.textContent = text === null ? "（沒有例子）" : text;
      if (built.error || text === null) {
        previewAfter.textContent = "";
        previewMsg.textContent = built.error || "";
        return;
      }
      try {
        const r = await api("POST", "/admin/api/trial", { text, op: built.op });
        if (mine !== seq) return;
        previewAfter.textContent = r.redacted;
        previewMsg.textContent = built.op.action === "hmac" && S.state.pseudonym.status === "missing" ? HMAC_OFF_NOTE : "";
      } catch (e) {
        if (mine !== seq) return;
        previewAfter.textContent = "";
        previewMsg.textContent = e.message;
      }
    }
    // 代號用規則名稱與前綴算：已經是假名化的自訂規則改名或改前綴，同一個號碼會換成另一個代號
    function syncRecodeWarn() {
      const stays = !builtin && row.action === "hmac" && select.value === "hmac";
      const renamed = stays && nameInput.value.trim() !== row.label;
      const reprefixed = stays && prefix.input.value.trim() !== (d.prefix || "");
      const what = renamed && reprefixed ? "改了名稱和前綴後" : renamed ? "改名後" : "改了前綴後";
      recodeWarn.textContent = `${what}，這種號碼的代號會跟以前不同，新舊 log 會串不起來`;
      recodeWarn.hidden = !(renamed || reprefixed);
    }
    const syncAction = () => {
      endsBox.hidden = select.value !== "keep_ends";
      if (prefix) prefix.box.hidden = select.value !== "hmac";
      syncRecodeWarn();
    };
    select.addEventListener("change", () => { syncAction(); schedulePreview(); });
    for (const input of [...ends.inputs, nameInput, examplesInput, countersInput, patternInput, fieldInput,
                         prefix && prefix.input]) {
      if (input) input.addEventListener("input", schedulePreview);
    }
    for (const input of [nameInput, prefix && prefix.input]) {
      if (input) input.addEventListener("input", syncRecodeWarn);
    }
    syncAction();

    const saveBtn = el("button", { type: "button", class: "btn", testid: "btn-save", text: builtin ? "儲存" : "試跑並儲存",
      onclick: async () => {
        problems.replaceChildren();
        const built = buildOp();
        if (built.error) {
          problems.append(el("li", { text: built.error }));
          return;
        }
        saveBtn.disabled = true;
        try {
          if (!(await confirmExposure(built.op))) return;
          await applyOp(built.op);
          closePanel();
        } catch (e) {
          for (const p of (e.data && e.data.problems) || []) problems.append(el("li", { text: p }));
          toast(e.message);
        } finally {
          saveBtn.disabled = false;
        }
      } });

    // 改了之後看得到的號碼比現在多（例如身分證改成自訂保留前 9 碼）：跟暫停、刪除一樣先確認。
    // 改成假名化不算露出：代號不含原號碼
    async function confirmExposure(op) {
      const text = previewText();
      if (text === null || op.action === "hmac") return true;
      const [now, next] = await Promise.all([
        api("POST", "/admin/api/trial", { text }),
        api("POST", "/admin/api/trial", { text, op }),
      ]);
      if (visibleCount(text, next.redacted) <= visibleNow(row.action, text, now.redacted)) return true;
      return confirmDialog({
        title: `⚠ 確定這樣改${row.group === "type" ? `「${row.label}」` : `：${row.label}`}？`,
        body: [
          el("p", { class: "exposes", testid: "confirm-message", text: "改了之後，結果會變成下面這樣，看得到的號碼比現在多。" }),
          el("div", { class: "diff" },
            el("div", { class: "old" }, "現在：", now.redacted),
            el("div", { class: "new exposes" }, "改了後：", next.redacted)),
          el("p", { class: "muted", text: "改錯了可以到「修改紀錄」回到上一版。" }),
        ],
        confirmText: "確定儲存",
      });
    }

    showPanel(el("section", { class: "panel", testid: "edit-panel" },
      el("h3", {}, `編輯：${row.label} `, builtin ? el("span", { class: "chip gray", text: "內建" }) : el("span", { class: "chip blue", text: "自訂" })),
      builtin ? el("p", { class: "muted", text: "內建的號碼類型只能改遮法；名稱與認號碼的方式不能改。" }) : null,
      el("table", { class: "form" }, el("tbody", {}, rows)),
      problems,
      el("div", { class: "actions" }, saveBtn,
        el("button", { type: "button", class: "btn ghost", testid: "btn-panel-cancel", text: "取消", onclick: closePanel }))),
      `row:${row.id}`);
  }

  const INLINE_FORMS = {
    sensitive_hint: {
      title: "新增：前面寫了這個詞（或欄位名稱是這個詞）也照遮",
      fields: () => {
        const word = el("input", { type: "text", testid: "input-word", "aria-label": "詞", placeholder: "例如：病患身分證、pin" });
        const types = S.state.mask.filter((r) => r.group === "type")
          .map((r) => [r.id.slice(r.id.indexOf(":") + 1), r.label]);
        const note = el("span", { class: "muted", testid: "hint-mode-note" });
        const showNote = () => {
          const label = (types.find(([value]) => value === type.value) || [, ""])[1];
          note.textContent = CONTEXT_TYPES.some(([value]) => value === type.value)
            ? "號碼前面寫了這個詞，打錯一碼也照遮"
            : `欄位名稱是這個詞時，整個值照「${label}」的遮法處理；長相不符合時整段遮掉`;
        };
        const type = el("select", { testid: "select-type", "aria-label": "對應的號碼類型", onchange: showNote },
          types.map(([value, label]) => el("option", { value, text: label })));
        showNote();
        return { rows: [formRow("詞", word), formRow("對應的號碼類型", type, el("br"), note)],
                 op: () => ({ op: "add_hint", kind: "sensitive", word: word.value.trim(), type: type.value }) };
      },
    },
    hint: {
      title: "新增：號碼前面寫了這個詞，或欄位名稱是這個詞 → 不遮",
      fields: () => {
        const word = el("input", { type: "text", testid: "input-word", "aria-label": "詞", placeholder: "例如：掛號序號、order_ref" });
        return { rows: [formRow("詞或欄位名稱", word, el("br"),
                                el("span", { class: "muted", text:
                                  `這個詞後面的${CONTEXT_TYPE_NAMES}都會放行（只對這幾類有效）；像「客戶」這種很常見的詞會放行太多，請選只寫在這種號碼前面的詞。` }))],
                 op: () => ({ op: "add_hint", kind: "not_sensitive", word: word.value.trim() }) };
      },
    },
    value: {
      title: "新增：只有這一個號碼不要遮",
      fields: () => {
        const value = el("input", { type: "text", testid: "input-value", "aria-label": "號碼", placeholder: "例如測試帳號的固定號碼" });
        return { rows: [formRow("號碼", value)], op: () => ({ op: "add_allow_value", value: value.value.trim() }) };
      },
    },
    field: {
      title: "新增：整個欄位都不檢查",
      fields: () => {
        const field = el("input", { type: "text", testid: "input-field", "aria-label": "欄位名稱", placeholder: "例如：user_ref" });
        return { rows: [formRow("欄位名稱", field, el("br"),
                                el("span", { class: "muted", text: "⚠ 欄位裡就算真的有個資也不會遮" }))],
                 op: () => ({ op: "add_allow_field", field: field.value.trim() }) };
      },
      confirm: (op) => confirmDialog({
        title: `⚠ 整個欄位 ${op.field} 都不檢查？`,
        body: [
          el("p", { text: `欄位 ${op.field} 裡就算真的有個資也不會遮，例如：` }),
          el("div", { class: "diff" }, el("div", { class: "new exposes" }, `${op.field}=${NOT_MASK_SAMPLE}`, " 會原樣出現在 log")),
          el("p", { class: "muted", text: "只把追蹤用的編號欄位（例如 rid、trace_id）加進來。" }),
        ],
        confirmText: "確定不檢查",
      }),
    },
  };

  function openInlineAdd(group) {
    const form = INLINE_FORMS[group];
    const { rows, op } = form.fields();
    const saveBtn = el("button", { type: "button", class: "btn", testid: "btn-save", text: "儲存",
      onclick: async () => {
        const built = op();
        if (form.confirm && !(await form.confirm(built))) return;
        saveBtn.disabled = true;
        try {
          await applyOp(built);
          closePanel();
        } catch (e) {
          toast(e.message);
        } finally {
          saveBtn.disabled = false;
        }
      } });
    showPanel(el("section", { class: "panel", testid: "add-inline-panel" },
      el("h3", { text: form.title }),
      el("table", { class: "form" }, el("tbody", {}, rows)),
      el("div", { class: "actions" }, saveBtn,
        el("button", { type: "button", class: "btn ghost", testid: "btn-panel-cancel", text: "取消", onclick: closePanel }))),
      `group:${group}`);
  }

  // ---- 新增流程（設計文件 4.3）------------------------------------------------------------
  // 貼上的那行 log 只留在瀏覽器，只送 trial、release-options（不送 AI、不進存檔的內容）；
  // 存檔只帶使用者自己選的值（詞、單一號碼、欄位名稱）或例子欄位自己打的例子。
  const SAMPLE_LOGS = { mask: "病患健保卡 0000 1234 5678", keep: "訂單 A123456789 已出貨" };
  const WIZARD_ACTIONS = ["mask", "hmac", "keep_last4", "drop", "keep_ends"];
  const CONTEXT_TYPE_NAMES = CONTEXT_TYPES.map(([, label]) => label).join("、");
  const NOT_INFERRED = "這個格式程式推不出來";
  const MAX_SELECTION = 200;
  const ALNUM = /[\p{L}\p{N}]/u;

  // 格式一樣的假號碼：數字換成隨機數字、英文字母換成同大小寫的隨機字母，其他字照原樣。
  // 圈選的真號碼只留在記憶體試跑貼上那行；例子欄位（會存進設定）放這個假號碼。
  function fakeLike(text) {
    const pick = (chars) => chars[Math.floor(Math.random() * chars.length)];
    const swap = (c) => {
      if (/[0-9]/.test(c)) return pick("0123456789");
      if (/[０-９]/.test(c)) return pick("０１２３４５６７８９");
      if (/[A-Z]/.test(c)) return pick("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
      if (/[a-z]/.test(c)) return pick("abcdefghijklmnopqrstuvwxyz");
      return c;
    };
    for (let i = 0; i < 20; i++) {
      const fake = [...text].map(swap).join("");
      if (fake !== text) return fake;
    }
    return [...text].map((c) => (/[0-9０-９A-Za-z]/.test(c) ? "*" : c)).join("");  // 可換的字太少、一直換回原樣時
  }

  function okCell(ok) {
    return el("td", { class: ok ? "res ok" : "res bad", text: ok ? "✔" : "✘" });
  }

  function openWizard() {
    const W = {
      step: 1, choice: null, text: "", trialFor: null, chars: [], marks: [], busy: false,
      hit: null, options: [], picked: null, hintWord: "",            // 不要遮
      sel: null, selExample: null, pattern: "", description: "", source: null,  // 要遮
      ok: false,
    };
    const problems = el("ul", { class: "problems", testid: "wizard-problems" });
    const showProblems = (list) => problems.replaceChildren(...list.map((p) => el("li", { text: p })));

    // ---- 步驟條與各步 ----
    const stepTitles = ["要遮還是不要遮", "給一個例子", "確認", "選遮法、試跑", "儲存"];
    const stepper = el("div", { class: "stepper" },
      stepTitles.map((t, i) => el("div", { class: "st", "data-n": String(i + 1), text: t })));
    const steps = [1, 2, 3, 4, 5].map((n) => el("div", { class: "wstep", testid: `step-${n}`, hidden: true }));

    // 第 1 步
    const choiceCard = (key, testid, icon, title, example) => el("button", {
      type: "button", class: "cbox", testid, "data-choice": key,
      onclick: () => {
        W.choice = key;
        for (const c of steps[0].querySelectorAll(".cbox")) c.classList.toggle("on", c.dataset.choice === key);
        syncNav();
      } }, `${icon} `, el("b", { text: title }), el("br"), el("span", { class: "muted", text: example }));
    steps[0].append(el("p", {}, el("b", { text: "第 1 步：你想做什麼？" })),
      el("div", { class: "choice" },
        choiceCard("mask", "choice-mask", "🔒", "有一種號碼要遮，但現在沒遮到", "例如公司自己的健保卡號、病歷號碼、員工編號"),
        choiceCard("keep", "choice-keep", "🟢", "某種號碼被遮錯了，讓它不要再被遮", "例如訂單編號被當成身分證遮掉")));

    // 第 2 步
    const pasteBox = el("textarea", { class: "paste", testid: "paste-box", "aria-label": "一行 log 或一個號碼",
                                      placeholder: "貼一行 log，或只打一個號碼",
                                      oninput: () => { W.text = pasteBox.value; syncNav(); } });
    const guide = (n, title, body) => el("div", { class: "guide-box" }, el("b", { text: `${n} ${title}` }), el("br"),
      el("span", { class: "muted", text: body }));
    steps[1].append(el("p", {}, el("b", { text: "第 2 步：給一個例子" }), "　貼一行 log，或只打一個號碼。"),
      el("div", { class: "guide" },
        guide("①", "在 Kibana 找到那一行", "用時間或關鍵字找到出問題的那一筆 log"),
        guide("②", "複製 message 欄位", "點開那一筆，複製 message 欄位的內容"),
        guide("③", "貼到下面", "貼進下面的框，一次一行就好")),
      el("p", { class: "note", text: "Kibana 裡只看得到遮過的樣子，請把被遮掉的地方改回原本的號碼，或換成格式一樣的假號碼。" }),
      pasteBox,
      el("div", {}, el("button", { type: "button", class: "link", testid: "btn-sample-log", text: "沒有 log？用範例試試",
        onclick: () => { pasteBox.value = SAMPLE_LOGS[W.choice] || SAMPLE_LOGS.mask; W.text = pasteBox.value; syncNav(); } })),
      el("p", { class: "muted", text: "貼上的內容只用來試跑，不會存進設定或修改紀錄。" }));

    // 第 3 步（兩種流程共用閘門處理結果）
    const output = el("div", { class: "trial-out", testid: "trial-output" });
    const outputHelp = el("p");
    const maskPart = el("div");
    const keepPart = el("div");
    steps[2].append(el("p", {}, el("b", { text: "第 3 步：確認" })), outputHelp, output, maskPart, keepPart);

    // 第 3 步：要遮
    const selInfo = el("p", { class: "muted" });
    const nameInput = el("input", { type: "text", testid: "input-name", "aria-label": "名稱", placeholder: "例如：健保卡號",
                                    maxLength: 200 });
    const examplesInput = el("textarea", { testid: "input-examples", "aria-label": "要遮的例子" });
    const countersInput = el("textarea", { testid: "input-counter-examples", "aria-label": "不該遮的例子" });
    const description = el("span", { testid: "rule-description", text: "圈選號碼或填例子後，這裡會說明怎麼認出這種號碼" });
    const advancedInput = el("textarea", { class: "mono", testid: "advanced-pattern", "aria-label": "正規表示式",
      oninput: () => {
        W.pattern = advancedInput.value.trim();
        W.source = "manual";
        W.description = "";
        description.textContent = W.pattern ? "自己寫的規則（進階）" : "請填正規表示式，或改用例子";
      } });
    const advanced = el("details", { class: "advanced" },
      el("summary", { text: "進階：直接寫正規表示式" }), advancedInput);
    const aiBtn = el("button", { type: "button", class: "btn ghost", testid: "btn-ai", text: "交給 AI 想規則",
                                 onclick: () => askAi() });
    const exampleNote = "一行一個。例子只填號碼本身，不要加前後的字；請用假號碼，這些例子會存進設定";
    maskPart.append(selInfo, el("table", { class: "form" }, el("tbody", {},
      formRow("名稱", nameInput),
      formRow("怎麼認出這種號碼", description, S.state.ai_enabled ? el("div", { class: "actions" }, aiBtn) : null, advanced),
      formRow("要遮的例子", examplesInput, el("br"), el("span", { class: "muted", text: exampleNote })),
      formRow("不該遮的例子", countersInput, el("br"),
        el("span", { class: "muted", text: "長得像但不該遮的號碼，一行一個；同樣請用假號碼，這些例子會存進設定" })))));

    let inferSeq = 0;
    let inferTimer = null;
    examplesInput.addEventListener("input", () => {
      if (W.source === "manual" || W.source === "ai") return;  // 自己寫或 AI 給的規則不自動蓋掉
      clearTimeout(inferTimer);
      inferTimer = setTimeout(runInfer, 300);
    });

    async function runInfer() {
      const mine = ++inferSeq;
      const examples = lines(examplesInput.value);
      if (!examples.length) {
        Object.assign(W, { pattern: "", description: "", source: null });
        description.textContent = "圈選號碼或填例子後，這裡會說明怎麼認出這種號碼";
        return;
      }
      try {
        const r = await api("POST", "/admin/api/infer", { examples });
        if (mine !== inferSeq) return;
        Object.assign(W, { pattern: r.pattern, description: r.description, source: "infer" });
        advancedInput.value = r.pattern;
        description.textContent = r.description;
      } catch (e) {
        if (mine !== inferSeq) return;
        Object.assign(W, { pattern: "", description: "", source: null });
        advancedInput.value = "";
        if (e.status === 422 && e.message.startsWith(NOT_INFERRED)) {
          description.textContent = S.state.ai_enabled
            ? `${NOT_INFERRED}。可以按「交給 AI 想規則」，或打開下面的進階自己寫。`
            : `${NOT_INFERRED}。可以打開下面的進階，自己寫正規表示式。`;
          advanced.open = true;
        } else {
          description.textContent = e.message;
        }
      }
    }

    async function askAi() {
      const examples = lines(examplesInput.value);
      if (!examples.length) {
        toast("請先填至少一個要遮的例子");
        return;
      }
      const name = nameInput.value.trim();
      const counters = lines(countersInput.value);
      const ok = await confirmDialog({
        title: "送到 Google Gemini 之前",
        body: [
          el("p", { text: `你輸入的例子會送到 Google Gemini。請確認這些不是真的${name || "號碼"}（可以把數字換掉，格式一樣就好）。` }),
          el("div", { class: "diff" },
            el("div", {}, "要遮的例子：", examples.join("、")),
            counters.length ? el("div", {}, "不該遮的例子：", counters.join("、")) : null,
            name ? el("div", {}, "名稱：", name) : null),
          el("p", { class: "muted", text: "只送上面這些，貼上的那行 log 不會送出。" }),
        ],
        confirmText: "都是假的，送出", testid: "dialog-ai-confirm", confirmTestid: "btn-ai-send",
      });
      if (!ok) return;
      const mine = ++inferSeq;
      aiBtn.disabled = true;
      description.textContent = "AI 想規則中…";
      try {
        const r = await api("POST", "/admin/api/ai/suggest", { examples, counter_examples: counters, name });
        if (mine !== inferSeq) return;
        Object.assign(W, { pattern: r.pattern, description: r.description, source: "ai" });
        advancedInput.value = r.pattern;
        description.textContent = r.description;
        if (!nameInput.value.trim()) nameInput.value = r.name;
      } catch (e) {
        if (mine !== inferSeq) return;
        description.textContent = e.message;
        advanced.open = true;
      } finally {
        aiBtn.disabled = false;
      }
    }

    // 圈選：把畫面上的選取範圍換回貼上文字的位置（以字元計，與閘門回傳的位置相同）
    function posOf(node, offset, side) {
      if (node === output) {
        const kids = output.children;
        return offset < kids.length ? Number(kids[offset].dataset.start) : W.chars.length;
      }
      const seg = (node.nodeType === Node.TEXT_NODE ? node.parentElement : node).closest("[data-start]");
      if (!seg) return null;  // 讀取中或錯誤訊息
      const start = Number(seg.dataset.start);
      const end = Number(seg.dataset.end);
      if (seg.dataset.mark) return side === "start" ? start : end;  // 已遮的地方整段算進去
      if (node.nodeType !== Node.TEXT_NODE) return offset === 0 ? start : end;
      return start + [...node.data.slice(0, offset)].length;
    }

    let selectSeq = 0;
    async function onSelect() {
      if (W.choice !== "mask") return;
      const sel = window.getSelection();
      if (!sel || !sel.rangeCount || sel.isCollapsed) return;
      const range = sel.getRangeAt(0);
      if (!output.contains(range.startContainer) || !output.contains(range.endContainer)) return;
      let s = posOf(range.startContainer, range.startOffset, "start");
      let e = posOf(range.endContainer, range.endOffset, "end");
      if (s === null || e === null || W.trialFor === null) return;
      while (s < e && /\s/u.test(W.chars[s])) s++;
      while (e > s && /\s/u.test(W.chars[e - 1])) e--;
      if (s >= e) return;
      if (e - s > MAX_SELECTION) {
        selInfo.textContent = `圈選的字太長（最多 ${MAX_SELECTION} 字），請只圈號碼本身`;
        return;
      }
      // 同一段又觸發一次（例如放開滑鼠後又按了鍵）且假號碼還在例子裡：不重做
      if (W.sel && W.sel.start === s && W.sel.end === e && lines(examplesInput.value).includes(W.selExample)) return;
      const mine = ++selectSeq;
      // 規則是 AI 給的或自己寫的：先問過才用圈選的號碼重新推
      let reinfer = true;
      if (W.source === "ai" || W.source === "manual") {
        reinfer = await confirmDialog({
          title: "用圈選的號碼重新推規則？",
          body: [el("p", { text: `目前的規則是${W.source === "ai" ? " AI 給的" : "你自己寫的"}，重新推會把它換掉。` }),
                 el("p", { class: "muted", text: "按「取消」會保留目前的規則，圈選的那段仍會拿來試跑。" })],
          confirmText: "換成重新推的規則", testid: "dialog-reselect",
        });
        if (mine !== selectSeq) return;
      }
      const example = fakeLike(W.chars.slice(s, e).join(""));
      W.sel = { start: s, end: e };
      const rest = lines(examplesInput.value).filter((l) => l !== W.selExample);
      examplesInput.value = [example, ...rest].join("\n");
      W.selExample = example;
      selInfo.textContent = `已放一個格式一樣的假號碼 ${example} 到「要遮的例子」（例子會存進設定，所以不放真的號碼）；圈選的那段只用來試跑。`;
      if (reinfer) runInfer();
    }
    for (const ev of ["mouseup", "keyup", "touchend"]) output.addEventListener(ev, onSelect);

    // 第 3 步：不要遮
    const hitInfo = el("p", { class: "hit-info" });
    const optionsBox = el("div", { class: "options" });
    keepPart.append(hitInfo, optionsBox);

    function optionLabel(o) {
      switch (o.kind) {
        case "hint": return `前面寫「${W.hintWord}」的號碼都不要遮（建議）`;
        case "field": return `欄位名稱是 ${o.field} 的都不要遮`;
        case "value": return `只有這一個號碼不要遮（${o.value}）`;
        case "allow_field": return `整個欄位都不檢查（${o.field}）`;
        case "edit_custom": return `去編輯這條規則（${o.name}）`;
        default: return "";
      }
    }

    async function pickOption(o) {
      if (o.kind === "edit_custom") {
        const row = S.state.mask.find((r) => r.id === `custom:${o.name}`);
        if (row) openEdit(row);  // 換掉新增流程，直接編輯那條規則
        else toast("找不到這條自訂規則，可能已被刪除，請重新整理");
        return;
      }
      if (o.kind === "allow_field" && !(await INLINE_FORMS.field.confirm({ field: o.field }))) {
        if (W.picked === o) W.picked = null;
        renderOptions();
        return;
      }
      W.picked = o;
      renderOptions();
    }

    function renderOptions() {
      optionsBox.replaceChildren(...W.options.map((o) => {
        const btn = el("button", { type: "button", class: W.picked === o ? "cbox opt on" : "cbox opt",
                                   testid: `release-option-${o.kind}`, text: optionLabel(o),
                                   onclick: () => pickOption(o) });
        const extra = [];
        if (o.kind === "hint") {
          extra.push(el("div", { class: "muted", text:
            `這個詞後面的這幾類號碼都會放行：${CONTEXT_TYPE_NAMES}。像「客戶」這種很常見的詞會放行太多，請選只寫在這種號碼前面的詞。` }));
          if (W.picked === o) {
            const word = el("input", { type: "text", testid: "input-hint-word", value: W.hintWord, "aria-label": "詞",
              oninput: () => { W.hintWord = word.value; btn.textContent = optionLabel(o); syncNav(); } });
            extra.push(el("div", {}, "詞：", word, el("span", { class: "muted", text: "　可以改成更準確的詞" })));
          }
        }
        if (o.kind === "allow_field") extra.push(el("div", { class: "warn-text", text: "⚠ 欄位裡就算真的有個資也不會遮" }));
        if (o.kind === "edit_custom") extra.push(el("div", { class: "muted", text: "補「不該遮」的例子或改規則" }));
        return el("div", { class: "opt-row" }, btn, extra);
      }));
      syncNav();
    }

    async function pickMark(i) {
      const m = W.marks[i];
      W.hit = m;
      W.picked = null;
      W.options = [];
      for (const b of output.querySelectorAll(".mark")) b.classList.toggle("on", b.dataset.index === String(i));
      hitInfo.textContent = `原文是 ${W.chars.slice(m.start, m.end).join("")}，被當成${m.label}遮掉了。這個號碼要怎麼放行？`;
      optionsBox.replaceChildren(el("p", { class: "muted", text: "讀取中…" }));
      syncNav();
      try {
        const r = await api("POST", "/admin/api/release-options", { text: W.text, start: m.start, end: m.end });
        if (W.hit !== m) return;
        W.options = r.options;
        const hint = r.options.find((o) => o.kind === "hint");
        W.hintWord = hint ? hint.word : "";
      } catch (e) {
        if (W.hit !== m) return;
        toast(e.message);
      }
      renderOptions();
    }

    function renderOutput() {
      const kids = [];
      let pos = 0;
      const plain = (a, b) => el("span", { "data-start": String(a), "data-end": String(b), text: W.chars.slice(a, b).join("") });
      W.marks.forEach((m, i) => {
        if (m.start > pos) kids.push(plain(pos, m.start));
        const props = { class: "mark", testid: `mark-${i}`, "data-start": String(m.start), "data-end": String(m.end),
                        "data-mark": "1", "data-index": String(i), text: m.replacement, title: `被當成${m.label}遮掉` };
        kids.push(W.choice === "keep"
          ? el("button", { ...props, type: "button", onclick: () => pickMark(i) })
          : el("span", props));
        pos = m.end;
      });
      if (pos < W.chars.length) kids.push(plain(pos, W.chars.length));
      output.replaceChildren(...kids);
    }

    let step3Seq = 0;
    async function enterStep3() {
      maskPart.hidden = W.choice !== "mask";
      keepPart.hidden = W.choice !== "keep";
      outputHelp.textContent = W.choice === "mask"
        ? "閘門現在這樣處理這一行（紅色是已經會遮的地方）。請用滑鼠圈選要遮的那一段："
        : "閘門現在這樣處理這一行，紅色是被遮掉的地方。請點一下被誤遮的那一處：";
      const key = `${W.choice}\n${W.text}`;
      if (W.trialFor === key) return;
      W.trialFor = null;
      Object.assign(W, { hit: null, options: [], picked: null, sel: null });
      hitInfo.textContent = "";
      optionsBox.replaceChildren();
      selInfo.textContent = "";
      output.replaceChildren(el("span", { class: "muted", text: "讀取中…" }));
      const mine = ++step3Seq;
      W.busy = true;
      syncNav();
      try {
        const r = await api("POST", "/admin/api/trial", { text: W.text });
        if (mine !== step3Seq) return;  // 已經回上一步或換了內容：舊的結果不用
        W.chars = [...W.text];
        W.marks = r.marks;
        W.trialFor = key;
        renderOutput();
        if (W.choice === "keep" && !W.marks.length) {
          hitInfo.textContent = "這一行現在沒有被遮的地方，不用放行。";
        }
      } catch (e) {
        if (mine !== step3Seq) return;
        output.replaceChildren(el("span", { class: "problems", text: e.message }));
      } finally {
        if (mine === step3Seq) {
          W.busy = false;
          syncNav();
        }
      }
    }

    function step3Problems() {
      if (W.choice !== "mask") return [];
      const out = [];
      if (!nameInput.value.trim()) out.push("請填名稱");
      if (!lines(examplesInput.value).length) out.push("請至少填一個要遮的例子");
      if (!W.pattern) out.push("還不知道怎麼認出這種號碼：請圈選號碼或填例子，或交給 AI、用進階自己寫");
      return out;
    }

    // 第 4 步：選遮法、試跑
    const actionSelect = el("select", { testid: "select-action", "aria-label": "遮成什麼樣子" },
      WIZARD_ACTIONS.map((a) => el("option", { value: a, text: actionLabel(a) })));
    const ends = keepEndsInputs({});
    const prefix = prefixInput("");
    const actionPart = el("table", { class: "form" },
      el("tbody", {}, formRow("遮成什麼樣子", actionSelect, ends.box, prefix.box)));
    const summary = el("p");
    const tableHolder = el("div", { class: "table-wrap" });
    steps[3].append(el("p", {}, el("b", { text: "第 4 步：試跑" }), "　用還沒儲存的設定跑一次，看結果對不對。"),
      actionPart, summary, tableHolder);
    const syncEnds = () => {
      ends.box.hidden = actionSelect.value !== "keep_ends";
      prefix.box.hidden = actionSelect.value !== "hmac";
    };
    syncEnds();
    let trialTimer = null;
    // 改了遮法就先停用儲存，等這次試跑通過才能存
    const scheduleTrial = () => {
      clearTimeout(trialTimer);
      trialSeq++;
      W.ok = false;
      syncNav();
      trialTimer = setTimeout(runTrial, 150);
    };
    actionSelect.addEventListener("change", () => { syncEnds(); scheduleTrial(); });
    for (const input of [...ends.inputs, prefix.input]) input.addEventListener("input", scheduleTrial);

    function maskOp() {
      const op = { op: "add_custom", name: nameInput.value.trim(), pattern: W.pattern, action: actionSelect.value,
                   description: W.description, examples: lines(examplesInput.value),
                   counter_examples: lines(countersInput.value) };
      if (op.action === "hmac") op.prefix = prefix.input.value.trim();
      if (op.action === "keep_ends") {
        const read = ends.read();
        if (read.error) return read;
        Object.assign(op, read);
      }
      return { op };
    }

    function keepOp() {
      const o = W.picked;
      switch (o && o.kind) {
        case "hint": return { op: "add_hint", kind: "not_sensitive", word: W.hintWord.trim() };
        case "field": return { op: "add_hint", kind: "not_sensitive", word: o.field };
        case "value": return { op: "add_allow_value", value: o.value };
        case "allow_field": return { op: "add_allow_field", field: o.field };
        default: return null;
      }
    }

    function trialTable(rows) {
      const body = el("tbody", {}, rows.map((r) => el("tr", {},
        el("td", {}, el("code", { text: r.text }), r.note ? el("div", { class: "muted", text: r.note }) : null),
        el("td", {}, el("code", { text: r.after })),
        el("td", { text: r.expected }),
        r.ok === null ? el("td", { class: "muted", text: "—" }) : okCell(r.ok))));
      return el("table", { class: "t", testid: "trial-table" },
        el("thead", {}, el("tr", {}, ["例子", "閘門處理後", "應該", "結果"].map((h) => el("th", { text: h })))), body);
    }

    // 貼上那行的結果：要遮的是圈選的那段每個英數字都被這條規則遮到；不要遮的是點的那處不再被遮
    function pastedRow(r, name) {
      const note = "貼上的那一行（只用來試跑，不會存）";
      if (W.choice === "keep") {
        const h = W.hit;
        return { text: W.text, after: r.redacted, expected: "點的那處不遮", note,
                 ok: !r.marks.some((m) => m.start < h.end && h.start < m.end) };
      }
      if (!W.sel) return { text: W.text, after: r.redacted, expected: "（只供參考）", note, ok: null };
      const own = r.marks.filter((m) => m.type === name);
      let ok = true;
      for (let i = W.sel.start; i < W.sel.end; i++) {
        if (ALNUM.test(W.chars[i]) && !own.some((m) => m.start <= i && i < m.end)) ok = false;
      }
      return { text: W.text, after: r.redacted, expected: "圈選的那段要遮", note, ok };
    }

    let trialSeq = 0;
    async function runTrial() {
      const mine = ++trialSeq;
      W.ok = false;
      syncNav();
      showProblems([]);
      tableHolder.replaceChildren(el("p", { class: "muted", text: "試跑中…" }));
      let op;
      let checkRows = [];
      let checkOk = true;
      try {
        if (W.choice === "mask") {
          const built = maskOp();
          if (built.error) throw new ApiError(built.error);
          op = built.op;
          const { op: _kind, ...body } = op;
          const c = await api("POST", "/admin/api/check", body);
          if (mine !== trialSeq) return;
          checkRows = c.rows.map((row) => ({ text: row.text, after: row.after, ok: row.ok,
                                             expected: row.expected === "mask" ? "要遮" : "不該遮" }));
          checkOk = c.ok;
          showProblems(c.problems);
        } else {
          op = keepOp();
        }
        const r = await api("POST", "/admin/api/trial", { text: W.text, op });
        if (mine !== trialSeq) return;
        const first = pastedRow(r, op.name);
        tableHolder.replaceChildren(trialTable([first, ...checkRows]));
        W.ok = checkOk && first.ok !== false;
        if (checkOk && first.ok === false) {
          showProblems([W.choice === "keep" ? "點的那處還是被遮，請換一個放行範圍" : "圈選的那段沒有被這條規則遮到，請回上一步改例子或規則"]);
        }
      } catch (e) {
        if (mine !== trialSeq) return;
        tableHolder.replaceChildren();
        showProblems(e.data && e.data.problems ? [e.message, ...e.data.problems] : [e.message]);
      }
      syncNav();
    }

    function enterStep4() {
      actionPart.hidden = W.choice !== "mask";
      stepper.children[3].textContent = W.choice === "mask" ? "選遮法、試跑" : "試跑";
      if (W.choice === "keep") {
        const o = W.picked;
        summary.textContent = `會新增：${optionLabel(o).replace("（建議）", "")}`;
      } else {
        summary.textContent = `會新增要遮的號碼：${nameInput.value.trim()}`;
      }
      runTrial();
    }

    // 第 5 步：儲存
    async function save() {
      const built = W.choice === "mask" ? maskOp() : { op: keepOp() };
      if (built.error) {
        showProblems([built.error]);
        return;
      }
      W.busy = true;
      syncNav();
      try {
        await applyOp(built.op);
      } catch (e) {
        showProblems(e.data && e.data.problems ? e.data.problems : []);
        if (e.data && e.data.rows) runTrial();
        toast(e.message);
        W.busy = false;
        syncNav();
        return;
      }
      W.busy = false;
      const v = S.state.version;
      steps[4].replaceChildren(
        el("p", {}, el("b", { text: "已儲存並套用" }), v ? `（第 ${v.number} 版），` : "，", "1 秒內生效。"),
        el("p", { class: "muted", text: "改錯了可以到「修改紀錄」回到上一版。" }),
        el("div", { class: "actions" },
          el("button", { type: "button", class: "btn", testid: "btn-wizard-done", text: "完成", onclick: closePanel })));
      goTo(5);
    }

    // ---- 導覽 ----
    const btnBack = el("button", { type: "button", class: "btn ghost", testid: "btn-back", text: "← 上一步",
                                   onclick: () => goTo(W.step - 1) });
    const btnNext = el("button", { type: "button", class: "btn", testid: "btn-next", text: "下一步 →",
                                   onclick: () => next() });
    const btnSave = el("button", { type: "button", class: "btn", testid: "btn-save-rule", text: "儲存並套用",
                                   onclick: () => save() });
    const btnCancel = el("button", { type: "button", class: "btn ghost", testid: "btn-wizard-cancel", text: "取消",
                                     onclick: closePanel });
    const footer = el("div", { class: "actions" }, btnBack, btnNext, btnSave, btnCancel);

    function canNext() {
      if (W.busy) return false;
      if (W.step === 1) return W.choice !== null;
      if (W.step === 2) return W.text.trim() !== "";
      if (W.step === 3) {
        if (W.trialFor === null) return false;
        if (W.choice === "mask") return true;
        return W.picked !== null && (W.picked.kind !== "hint" || W.hintWord.trim() !== "");
      }
      return false;
    }

    function syncNav() {
      btnBack.hidden = W.step === 1 || W.step === 5;
      btnNext.hidden = W.step >= 4;
      btnSave.hidden = W.step !== 4;
      btnCancel.hidden = W.step === 5;
      btnNext.disabled = !canNext();
      btnSave.disabled = W.busy || !W.ok;
      btnBack.disabled = W.busy && W.step === 4;  // 儲存中不能回上一步
    }

    function next() {
      if (W.step === 3) {
        const list = step3Problems();
        showProblems(list);
        if (list.length) return;
      }
      goTo(W.step + 1);
    }

    function goTo(n) {
      W.step = n;
      showProblems([]);
      steps.forEach((s, i) => { s.hidden = i + 1 !== n; });
      [...stepper.children].forEach((st, i) => {
        st.classList.toggle("on", i + 1 === n);
        st.classList.toggle("done", i + 1 < n);
      });
      if (n !== 4) { clearTimeout(trialTimer); trialSeq++; W.ok = false; }
      if (n !== 3 && W.busy && n !== 5) { step3Seq++; W.busy = false; }  // 離開第 3 步時放掉還沒回來的試跑
      syncNav();
      if (n === 3) enterStep3();
      if (n === 4) enterStep4();
    }

    const wizard = el("section", { class: "panel wizard", testid: "wizard" },
      el("h3", { text: "新增規則" }), stepper, ...steps, problems, footer);
    goTo(1);  // 先只留第 1 步，焦點才會落在看得到的輸入框
    showPanel(wizard, "top");
  }

  // ---- 查代號（設計文件 6.2）-------------------------------------------------------------
  // 輸入的號碼只送這一次換算：不進提示訊息、網址、瀏覽器儲存或修改紀錄，送出就清空輸入框；
  // 換出的代號只顯示在結果區，換分頁或重新整理就不見。
  function typeName(type) {
    if (type === "unknown") return "（不認得的類型）";
    const hit = S.state.lookup.types.find((t) => t.type === type);
    if (hit) return hit.label;
    const row = S.state.mask.find((r) => r.id === `type:${type}` || r.id === `custom:${type}`);
    return row ? row.label : type;
  }

  function lookupLogTable(items) {
    if (!items.length) return el("p", { class: "muted", text: "還沒有換算紀錄。" });
    return el("div", { class: "table-wrap" }, el("table", { class: "t log" },
      el("thead", {}, el("tr", {}, ["時間", "號碼類型", "結果"].map((h) => el("th", { text: h })))),
      el("tbody", {}, items.map((it) => el("tr", { class: "log-row" },
        el("td", { text: shortTime(it.time) }),
        el("td", { text: typeName(it.type) }),
        el("td", { class: it.ok ? "res ok" : "res bad", text: it.ok ? "成功" : "失敗" }))))));
  }

  async function copyCode(code) {
    try {
      await navigator.clipboard.writeText(code.textContent);
      toast("已複製代號", true);
    } catch (_) {
      // 瀏覽器不讓網頁寫剪貼簿時：幫忙選取，讓使用者自己按 Ctrl+C
      const range = document.createRange();
      range.selectNodeContents(code);
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
      toast("無法自動複製，已選取代號，請按 Ctrl+C 複製");
    }
  }

  function buildLookup() {
    const st = S.state;
    const off = (text) => el("p", { class: "note", testid: "lookup-off", text });
    if (st.pseudonym.status === "missing") {
      return off("閘門讀不到金鑰，假名化還沒啟用（目前以整段遮掉代替），所以沒有代號可以查。請管理者設定金鑰後重新啟動閘門。");
    }
    const logBox = el("div", { testid: "lookup-log" }, el("p", { class: "muted", text: "讀取中…" }));
    async function refreshLog() {
      try {
        logBox.replaceChildren(lookupLogTable((await api("GET", "/admin/api/lookups")).items));
      } catch (e) {
        logBox.replaceChildren(el("p", { class: "problems", text: e.message }));
      }
    }
    refreshLog();
    const intro = el("p", { class: "muted",
      text: "輸入一個人的號碼，換算成 log 裡的代號。號碼只用在這次換算，不會存下來，也不會留在畫面上。" });
    let form;
    if (!st.lookup.types.length) {
      form = el("p", { class: "muted", testid: "lookup-none",
                       text: "目前沒有號碼類型設定為假名化。到「要遮的」把遮法改成「假名化」後，這裡就能查。" });
    } else {
      const type = el("select", { testid: "lookup-type", "aria-label": "號碼類型" },
        st.lookup.types.map((t) => el("option", { value: t.type, text: t.label })));
      const value = noSpellcheck(el("input", { type: "text", testid: "lookup-value", "aria-label": "號碼",
                                               placeholder: "輸入號碼", autocomplete: "off", maxLength: 200 }));
      const result = el("div", { class: "lookup-result", testid: "lookup-result", hidden: true });
      // 錯誤（含超過次數上限）留在輸入框下面，不用幾秒就消失的提示框
      const error = el("p", { class: "lookup-error", testid: "lookup-error", role: "alert", hidden: true });
      const showError = (message) => { error.textContent = message; error.hidden = false; };
      const btn = el("button", { type: "button", class: "btn", testid: "btn-lookup", text: "換算" });
      // 換算中按 Enter 不再送一次（按鈕停用擋不住鍵盤）；萬一有較早的回應晚到，只顯示最後一次的結果
      let running = false;
      let seq = 0;
      const run = async () => {
        if (running) return;
        const number = value.value;
        value.value = "";
        result.hidden = true;
        result.replaceChildren();
        error.hidden = true;
        if (!number.trim()) {
          showError("請輸入號碼");
          return;
        }
        running = true;
        btn.disabled = true;
        const mine = ++seq;
        try {
          const { code } = await api("POST", "/admin/api/lookup", { type: type.value, value: number });
          if (mine !== seq) return;
          const codeEl = el("code", { class: "lookup-code", text: code });
          result.replaceChildren(
            el("div", { class: "lookup-line" }, "代號：", codeEl, " ",
              el("button", { type: "button", class: "btn ghost", testid: "btn-copy-code", text: "複製",
                             onclick: () => copyCode(codeEl) })),
            el("p", { class: "muted", text: LOOKUP_HINT }));
          result.hidden = false;
        } catch (e) {
          if (mine === seq) showError(e.message);
        } finally {
          running = false;
          btn.disabled = false;
          refreshLog();
        }
      };
      btn.addEventListener("click", run);
      value.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
      form = el("div", {},
        el("div", { class: "lookup-form" }, type, value, btn),
        error,
        result);
    }
    return el("div", {}, intro, form,
      el("h3", { class: "sub", text: "最近的換算紀錄" }),
      el("p", { class: "muted", text: "只記時間、類型與成功與否，不記號碼或代號。" }),
      logBox);
  }

  // 同一份設定只建一次：讀完修改紀錄重畫整頁時，不要清掉剛換出的結果
  function renderLookup() {
    if (!S.lookupView || S.lookupView.state !== S.state) S.lookupView = { state: S.state, node: buildLookup() };
    return S.lookupView.node;
  }

  // ---- 金鑰換過了 ------------------------------------------------------------------------
  async function ackPepper() {
    const ok = await confirmDialog({
      title: "⚠ 確認金鑰是有意更換的？",
      body: [
        el("p", { class: "exposes",
                  text: "換了金鑰之後，同一個號碼在新的 log 裡會換成另一個代號，跟換之前的 log 串不起來，而且無法復原。" }),
        el("p", { class: "muted",
                  text: "確認後警告會消失，修改紀錄會多一筆「確認金鑰已更換」。如果不是有意更換，請先別按，改回原本的金鑰後重新啟動閘門。" }),
      ],
      confirmText: "確認是有意更換",
    });
    if (!ok) return;
    try {
      saved(await guarded(() => api("POST", "/admin/api/pepper/ack", { etag: S.state.etag })), "已確認金鑰更換");
    } catch (e) {
      toast(e.message);
    }
  }

  // ---- 整頁 ----------------------------------------------------------------------------
  function render() {
    const st = S.state;
    if (!st) return;
    byTestId("ai-status").textContent = st.ai_enabled ? "AI 輔助：已啟用" : "AI 輔助：未設定";
    byTestId("ai-status").className = st.ai_enabled ? "chip" : "chip gray";
    byTestId("version").textContent = st.version
      ? `第 ${st.version.number} 版．${shortTime(st.version.time)} 儲存`
      : "還沒有修改紀錄";
    // 設定檔關掉換算功能時，整個「查代號」分頁不顯示
    byTestId("tab-lookup").hidden = !st.lookup.enabled;
    if (S.tab === "lookup" && !st.lookup.enabled) S.tab = "mask";
    const counts = { mask: `要遮的（${st.mask.length}）`, not_mask: `不要遮的（${st.not_mask.length}）`,
                     history: S.history ? `修改紀錄（${S.history.length}）` : "修改紀錄", lookup: "查代號" };
    for (const tab of document.querySelectorAll(".tab")) {
      tab.textContent = counts[tab.dataset.tab];
      tab.classList.toggle("on", tab.dataset.tab === S.tab);
      tab.setAttribute("aria-selected", String(tab.dataset.tab === S.tab));
    }
    byTestId("banner-pepper").hidden = st.pseudonym.status !== "changed";
    // 重畫會把表單搬到新的位置：焦點原本在表單裡就放回去
    const active = S.panel && S.panel.node.contains(document.activeElement) ? document.activeElement : null;
    // 表單已經在上方就不搬：搬動 DOM 會讓使用者選取的文字消失
    const top = $("#panel-top");
    if (S.panel && S.panel.at === "top") {
      if (S.panel.node.parentNode !== top) top.replaceChildren(S.panel.node);
    } else {
      top.replaceChildren();
    }
    const view = { mask: renderMask, not_mask: renderNotMask, history: renderHistory, lookup: renderLookup }[S.tab]();
    $("#view").replaceChildren(view);
    if (active && active !== document.activeElement && active.isConnected) active.focus();
  }

  function setTab(tab) {
    if (tab === S.tab) return;
    S.tab = tab;
    S.lookupView = null;  // 換分頁就清掉換算結果
    closePanel();  // 會重畫
  }

  async function start() {
    for (const tab of document.querySelectorAll(".tab")) tab.addEventListener("click", () => setTab(tab.dataset.tab));
    byTestId("btn-add").addEventListener("click", openWizard);
    byTestId("btn-pepper-ack").addEventListener("click", ackPepper);
    try {
      S.state = await api("GET", "/admin/api/state");
    } catch (e) {
      if (e.expired) return;  // 帳號密碼登入的 session 不能用了：api() 已經導回登入頁
      $("#view").replaceChildren(el("p", { class: "problems", text: e.message }));
      return;
    }
    render();
    loadHistory();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
