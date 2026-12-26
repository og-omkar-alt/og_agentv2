// Local OS Agent — WhatsApp Web Content Script (Phase 5 — STRICTLY DRAFT-ONLY)
// Hard structural invariant:
//   - ONLY supports `whatsapp.search_chats` and `whatsapp.fill_draft`.
//   - NEVER clicks any Send button and NEVER dispatches Enter key events.
//   - Verifies the opened chat header matches `expected_display_name` before filling (DOM TOCTOU guard).

(() => {
  if (window.__LOCAL_OS_AGENT_WA_LOADED__) return;
  window.__LOCAL_OS_AGENT_WA_LOADED__ = true;

  const SELECTORS = {
    searchBox: [
      '#side div[contenteditable="true"][data-tab="3"]',
      '#side div[role="textbox"][data-lexical-editor="true"]',
      '#side div[contenteditable="true"][role="textbox"]',
      '#side div[contenteditable="true"]',
      '#side input[type="text"]',
      'div[role="textbox"][aria-label*="Search" i]',
      'div[role="textbox"][title*="Search" i]',
    ],
    searchButton: [
      '#side button[aria-label*="Search" i]',
    ],
    chatRow: [
      '#pane-side div[role="listitem"]',
      '#pane-side div[role="row"]',
      '#pane-side [data-testid="cell-frame-container"]',
      '#pane-side [role="gridcell"]',
    ],
    chatTitle: [
      'span[dir="auto"][title]',
      'span[title]',
      '[data-testid="cell-frame-title"] span',
      'span[dir="auto"]',
    ],
    activeHeaderTitle: [
      '#main header span[dir="auto"][title]',
      '#main header span[title]',
      '#main header [data-testid="conversation-info-header-chat-title"]',
      '#main header span[dir="auto"]',
    ],
    composeBox: [
      '#main footer div[contenteditable="true"][data-tab="10"]',
      '#main footer div[role="textbox"][data-lexical-editor="true"]',
      '#main footer div[contenteditable="true"][role="textbox"]',
      '#main footer div[contenteditable="true"]',
    ],
  };

  const HEADER_SUBTITLE_RE = /^(?:online|typing\.\.\.|recording audio\.\.\.|last seen.*|click here for contact info|select messages)$/i;
  const LOGGED_OUT_TEXT_RE = /link with phone number|use whatsapp on your computer|log in with phone number/i;
  const LOADING_CHATS_RE = /loading your chats|organizing messages/i;
  const NO_RESULTS_TEXT_RE = /no chats,\s*contacts or messages found/i;

  function isElementVisible(el) {
    if (!el || typeof el.getBoundingClientRect !== "function") return false;
    if (el.offsetParent === null) return false;
    const rect = el.getBoundingClientRect();
    if (!rect || rect.width <= 0 || rect.height <= 0) return false;
    let node = el;
    while (node && node.nodeType === 1) {
      const style = window.getComputedStyle(node);
      if (style && (style.display === "none" || style.visibility === "hidden")) {
        return false;
      }
      node = node.parentElement;
    }
    return true;
  }

  function queryFirst(list, root = document) {
    for (const sel of list) {
      const els = Array.from(root.querySelectorAll(sel));
      for (const el of els) {
        if (isElementVisible(el)) return el;
      }
    }
    return null;
  }

  const INVISIBLE_UNICODE_RE = /[\u200b-\u200f\u202a-\u202e\u2060\ufeff]/g;

  function normalizeMatchText(raw) {
    return String(raw || "")
      .normalize("NFKC")
      .replace(INVISIBLE_UNICODE_RE, "")
      .replace(/\u00a0/g, " ")
      .replace(/\s+/g, " ")
      .trim()
      .toLowerCase();
  }

  function queryAllRows() {
    const seen = new Set();
    const out = [];
    for (const sel of SELECTORS.chatRow) {
      const els = Array.from(document.querySelectorAll(sel)).filter(isElementVisible);
      for (const el of els) {
        if (!seen.has(el)) {
          seen.add(el);
          out.push(el);
        }
      }
    }
    return out;
  }

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function isLoggedOutScreen() {
    const bodyText = (document.body?.innerText || "").slice(0, 2000);
    if (LOADING_CHATS_RE.test(bodyText)) return false;
    if (document.querySelector('canvas[aria-label*="Scan"]')) return true;
    if (document.querySelector('[data-ref] canvas')) return true;
    return LOGGED_OUT_TEXT_RE.test(bodyText);
  }

  function getActiveHeaderTitleText() {
    for (const sel of SELECTORS.activeHeaderTitle) {
      const els = Array.from(document.querySelectorAll(sel)).filter(isElementVisible);
      for (const el of els) {
        const txt = (el.getAttribute("title") || el.textContent || "").trim();
        if (txt && !HEADER_SUBTITLE_RE.test(txt)) {
          return txt;
        }
      }
    }
    return "";
  }

  function findSearchBoxOrExpand() {
    const existing = queryFirst(SELECTORS.searchBox);
    if (existing) return existing;
    return null;
  }

  async function waitForWhatsAppReady(timeoutMs = 15000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (isLoggedOutScreen()) {
        return {
          ready: false,
          loggedOut: true,
          error: "WhatsApp Web is logged out (QR login screen detected). Scan the QR code in Chrome once.",
        };
      }
      const box = findSearchBoxOrExpand();
      const pane = document.querySelector("#pane-side");
      if (box || (pane && isElementVisible(pane))) {
        return { ready: true, loggedOut: false };
      }
      await sleep(300);
    }
    if (isLoggedOutScreen()) {
      return {
        ready: false,
        loggedOut: true,
        error: "WhatsApp Web is logged out (QR login screen detected). Scan the QR code in Chrome once.",
      };
    }
    return {
      ready: false,
      loggedOut: false,
      error: "WhatsApp Web did not finish loading within 15s (search box not found).",
    };
  }

  async function ensureSearchBox() {
    let box = queryFirst(SELECTORS.searchBox);
    if (box) return box;
    const searchBtn = queryFirst(SELECTORS.searchButton);
    if (searchBtn) {
      searchBtn.click();
      await sleep(300);
      box = queryFirst(SELECTORS.searchBox);
    }
    return box;
  }

  function setEditableText(el, text) {
    // Click WhatsApp's cancel/clear search button inside #side if present
    if (el.closest("#side")) {
      const clearBtn = document.querySelector('#side button[aria-label*="Cancel search" i], #side [data-testid="x-alt"]');
      if (clearBtn && isElementVisible(clearBtn)) {
        try {
          clearBtn.click();
        } catch (_e) {}
      }
    }
    el.focus();
    const tag = (el.tagName || "").toUpperCase();
    if (tag === "INPUT" || tag === "TEXTAREA") {
      el.value = text;
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      return;
    }
    // Lexical / contenteditable replacement without key events
    const sel = window.getSelection();
    if (sel) {
      const range = document.createRange();
      range.selectNodeContents(el);
      sel.removeAllRanges();
      sel.addRange(range);
    }
    document.execCommand("delete", false, null);
    document.execCommand("insertText", false, text);
    el.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: text }));
  }

  function clickChatRow(row) {
    const inner = row.querySelector('span[title]') || row.querySelector('div[role="gridcell"]') || row;
    for (const evtType of ["mousedown", "mouseup", "click"]) {
      inner.dispatchEvent(new MouseEvent(evtType, { bubbles: true, cancelable: true, view: window }));
    }
  }

  function hasNoResultsText() {
    const pane = document.querySelector("#pane-side") || document.querySelector("#side");
    if (!pane) return false;
    return NO_RESULTS_TEXT_RE.test((pane.innerText || "").slice(0, 1000));
  }

  function rowMatchesExpectedQuery(row, expectedQuery) {
    const needle = normalizeMatchText(expectedQuery);
    if (!needle) return true;
    const titleEl = queryFirst(SELECTORS.chatTitle, row);
    const dn = normalizeMatchText(titleEl?.getAttribute("title") || titleEl?.textContent || "");
    if (!dn) return false;
    if (dn === needle || dn.includes(needle)) return true;
    const tokens = needle.split(" ").filter(Boolean);
    return tokens.length > 0 && tokens.every((t) => dn.includes(t));
  }

  async function pollForSearchRows(timeoutMs = 2500, expectedQuery = "") {
    const deadline = Date.now() + timeoutMs;
    const needle = normalizeMatchText(expectedQuery);
    while (Date.now() < deadline) {
      if (hasNoResultsText()) return [];
      const rows = queryAllRows();
      if (rows.length > 0) {
        if (!needle) return rows;
        // Wait until at least one visible row matches the requested recipient
        // so stale pre-search sidebar rows are never returned prematurely.
        const matching = rows.filter((r) => rowMatchesExpectedQuery(r, needle));
        if (matching.length > 0) return rows;
      }
      await sleep(150);
    }
    if (hasNoResultsText()) return [];
    const finalRows = queryAllRows();
    if (!needle) return finalRows;
    // Fail closed if the expected recipient never appeared among search results.
    return finalRows.filter((r) => rowMatchesExpectedQuery(r, needle));
  }

  function extractRowInfo(row, idx) {
    const titleEl = queryFirst(SELECTORS.chatTitle, row);
    const rawDisplayName = (titleEl?.getAttribute("title") || titleEl?.textContent || "")
      .normalize("NFKC")
      .replace(INVISIBLE_UNICODE_RE, "")
      .replace(/\u00a0/g, " ")
      .replace(/\s+/g, " ")
      .trim();
    if (!rawDisplayName) return null;
    const displayName = rawDisplayName;
    const rawText = (row.innerText || "")
      .normalize("NFKC")
      .replace(INVISIBLE_UNICODE_RE, "")
      .replace(/\u00a0/g, " ")
      .replace(/\s+/g, " ")
      .trim();
    const snippet = rawText.startsWith(displayName)
      ? rawText.slice(displayName.length).trim().slice(0, 140)
      : rawText.slice(0, 140);
    // Keep the row token stable when a new message changes the preview. The
    // position still distinguishes same-name rows within this search snapshot;
    // duplicate names also require the preview match at dispatch time below.
    const fingerprintInput = normalizeMatchText(displayName);
    let fingerprint = 2166136261;
    for (let i = 0; i < fingerprintInput.length; i++) {
      fingerprint ^= fingerprintInput.charCodeAt(i);
      fingerprint = Math.imul(fingerprint, 16777619) >>> 0;
    }
    return {
      chat_id: `wa_row_${idx}_${fingerprint.toString(16)}`,
      display_name: displayName.slice(0, 80),
      last_message_snippet: snippet,
    };
  }

  const CLEAR_SEARCH_SELECTORS = [
    '#side button[aria-label*="Cancel" i]',
    '#side button[aria-label*="Clear" i]',
    '#side span[data-icon="x-alt"]',
    '#side span[data-icon="search-refreshed"]',
  ];

  async function clearSidebarSearch(searchBox) {
    for (const sel of CLEAR_SEARCH_SELECTORS) {
      const el = document.querySelector(sel);
      if (el && isElementVisible(el)) {
        try {
          el.click();
          break;
        } catch (_e) {}
      }
    }
    await sleep(150);
    const box = searchBox || queryFirst(SELECTORS.searchBox);
    if (!box) return;
    const tag = (box.tagName || "").toUpperCase();
    if (tag === "INPUT" || tag === "TEXTAREA") {
      if ((box.value || "").trim().length > 0) {
        box.focus();
        box.value = "";
        box.dispatchEvent(new Event("input", { bubbles: true }));
        box.dispatchEvent(new Event("change", { bubbles: true }));
      }
      return;
    }
    if ((box.textContent || "").trim().length > 0) {
      box.focus();
      const sel = window.getSelection();
      if (sel) {
        const range = document.createRange();
        range.selectNodeContents(box);
        sel.removeAllRanges();
        sel.addRange(range);
      }
      document.execCommand("delete", false, null);
      box.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "deleteContentBackward" }));
    }
  }

  async function searchChats(query, limit) {
    const readyState = await waitForWhatsAppReady(15000);
    if (!readyState.ready) {
      return { ok: false, error: readyState.error };
    }
    const box = await ensureSearchBox();
    if (!box) {
      return { ok: false, error: "WhatsApp Web search box not found (is WhatsApp Web logged in?)." };
    }
    let succeeded = false;
    try {
      await clearSidebarSearch(box);
      setEditableText(box, String(query || "").slice(0, 60));

      const rows = await pollForSearchRows(2500, query);
      const chats = [];
      const capped = Math.max(1, Math.min(Number(limit) || 6, 8));
      for (let i = 0; i < rows.length && chats.length < capped; i++) {
        const info = extractRowInfo(rows[i], i);
        if (info && !chats.some((c) => c.chat_id === info.chat_id)) {
          chats.push(info);
        }
      }
      succeeded = true;
      return { ok: true, chats };
    } finally {
      if (!succeeded) {
        await clearSidebarSearch(box);
      }
    }
  }

  async function fillDraft(chatId, searchAlias, expectedDisplayName, expectedSnippet, message) {
    const expectedChatId = String(chatId || "").trim();
    const searchQuery = String(searchAlias || "").trim();
    const targetName = String(expectedDisplayName || "").trim();
    const draftText = String(message || "").slice(0, 1000);
    if (!expectedChatId || !searchQuery || !targetName || !draftText) {
      return { ok: false, error: "Missing selected chat identity, search alias, expected display name, or draft." };
    }

    const readyState = await waitForWhatsAppReady(15000);
    if (!readyState.ready) {
      return { ok: false, error: readyState.error };
    }
    const box = await ensureSearchBox();
    if (!box) {
      return { ok: false, error: "WhatsApp Web search box not found." };
    }
    setEditableText(box, searchQuery);

    const rows = await pollForSearchRows(2500, targetName);
    let targetRow = null;
    const namedRows = [];
    const targetNorm = normalizeMatchText(targetName);
    for (const row of rows) {
      const titleEl = queryFirst(SELECTORS.chatTitle, row);
      const dnNorm = normalizeMatchText(titleEl?.getAttribute("title") || titleEl?.textContent || "");
      const info = extractRowInfo(row, rows.indexOf(row));
      if (dnNorm === targetNorm) {
        namedRows.push({ row, info });
      }
    }
    if (namedRows.length === 1) {
      // A unique exact display name remains unambiguous if its preview changed.
      targetRow = namedRows[0].row;
    } else {
      // Duplicate names stay fail-closed unless both the row token and preview
      // still identify the originally reviewed row.
      const exact = namedRows.find(({ info }) => info?.chat_id === expectedChatId &&
        info?.last_message_snippet === String(expectedSnippet || ""));
      if (exact) targetRow = exact.row;
    }
    if (!targetRow) {
      return { ok: false, error: `DOM TOCTOU abort: selected chat '${targetName}' changed or is no longer present.` };
    }

    clickChatRow(targetRow);

    // Poll up to 3500ms for active chat header TOCTOU match and composeBox mount
    const deadline = Date.now() + 3500;
    let activeTitle = "";
    let compose = null;
    while (Date.now() < deadline) {
      await sleep(200);
      activeTitle = getActiveHeaderTitleText();
      compose = queryFirst(SELECTORS.composeBox);
      if (normalizeMatchText(activeTitle) && normalizeMatchText(activeTitle) === targetNorm && compose) {
        break;
      }
    }

    // DOM TOCTOU verification: confirm active chat header matches expectedDisplayName BEFORE typing
    if (!normalizeMatchText(activeTitle) || normalizeMatchText(activeTitle) !== targetNorm) {
      return {
        ok: false,
        error: `DOM TOCTOU abort: active chat header '${activeTitle}' != expected '${targetName}'.`,
      };
    }

    if (!compose) {
      return { ok: false, error: "WhatsApp Web message input box not found." };
    }

    // Fill draft ONLY and STOP. User reviews and submits manually.
    setEditableText(compose, draftText);
    return { ok: true, draft_filled: true, auto_sent: false, active_chat: activeTitle };
  }

  const GENERIC_QUERY_RE = /^(?:file|files|doc|docs|document|pdf|docx|xlsx|ppt|pptx|image|media|attachment|latest|recent)$/i;
  const _fileChunks = new Map();

  function _decodeBase64ToBytes(b64) {
    const cleaned = String(b64 || "").replace(/\s+/g, "");
    const bin = atob(cleaned);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes;
  }

  function _decodeChunksToBytes(chunks) {
    // Defensive: if any non-final chunk contains '=' padding, decode chunks individually
    const hasInternalPadding = chunks.some((c, i) => i < chunks.length - 1 && c.includes("="));
    if (!hasInternalPadding) {
      return _decodeBase64ToBytes(chunks.join(""));
    }
    const arrays = chunks.map(_decodeBase64ToBytes);
    const totalLen = arrays.reduce((sum, a) => sum + a.length, 0);
    const merged = new Uint8Array(totalLen);
    let offset = 0;
    for (const a of arrays) {
      merged.set(a, offset);
      offset += a.length;
    }
    return merged;
  }

  function _cardMatchesExts(text, expectedExts) {
    if (!expectedExts || expectedExts.length === 0) return true;
    const low = String(text || "").toLowerCase();
    for (const rawExt of expectedExts) {
      const bare = String(rawExt || "").replace(/^\./, "").toLowerCase();
      if (!bare) continue;
      if (low.includes(`.${bare}`)) return true;
      const badgeRe = new RegExp(`(?:^|[^a-z0-9])${bare}(?:$|[^a-z0-9])`, "i");
      if (badgeRe.test(low)) return true;
    }
    return false;
  }

  function _bubbleSenderText(bubble) {
    const parts = [];
    const preEl = bubble.querySelector("[data-pre-plain-text]") || (bubble.hasAttribute("data-pre-plain-text") ? bubble : null);
    if (preEl) parts.push(preEl.getAttribute("data-pre-plain-text") || "");
    const authorSpans = bubble.querySelectorAll('span[dir="auto"][aria-label], span[dir="auto"]');
    for (let i = 0; i < Math.min(authorSpans.length, 3); i++) {
      parts.push(authorSpans[i].textContent || "");
    }
    return parts.join(" ").toLowerCase();
  }

  function _findMatchingDownloadButton(query, expectedExts, senderFilter) {
    const main = document.querySelector("#main");
    if (!main) return null;
    const exts = Array.isArray(expectedExts) ? expectedExts.filter(Boolean) : [];
    const senderLow = String(senderFilter || "").trim().toLowerCase();
    const isGeneric = !query || GENERIC_QUERY_RE.test(query.trim());
    const qLow = String(query || "").trim().toLowerCase();
    const extBareSet = new Set(exts.map((e) => String(e).replace(/^\./, "").toLowerCase()));
    const tokens = qLow
      .split(/\s+/)
      .filter((t) => t.length >= 2 && !GENERIC_QUERY_RE.test(t) && !extBareSet.has(t.replace(/^\./, "")));

    // Scan visible message containers from bottom (most recent) to top
    const msgEls = Array.from(
      main.querySelectorAll('div[role="row"], div.message-in, div.message-out, [data-id]')
    ).filter(isElementVisible);

    const isDownloadBtn = (btn) => {
      if (!btn || !isElementVisible(btn)) return false;
      const aria = (btn.getAttribute("aria-label") || btn.getAttribute("title") || "").toLowerCase();
      if (/send|forward|delete|reply|react|star|copy/i.test(aria)) return false;
      if (/download/i.test(aria)) return true;
      if (btn.querySelector('[data-icon*="download" i], [data-icon*="media-download" i], [data-icon*="document" i]')) {
        return true;
      }
      return false;
    };

    let fallbackCandidate = null;
    for (let i = msgEls.length - 1; i >= 0; i--) {
      const m = msgEls[i];
      const txt = (m.innerText || "").toLowerCase();
      const hasDocMarker =
        /\.(?:pdf|docx?|xlsx?|pptx?|csv|txt|zip)/i.test(txt) ||
        Boolean(m.querySelector('[data-icon*="download" i], [data-icon*="media-download" i], [data-testid*="audio-download"], [data-testid*="document-thumb"]'));
      if (!hasDocMarker) continue;

      // STRICT extension filter: never pick a .pdf when user requested .pptx
      if (exts.length > 0 && !_cardMatchesExts(txt, exts)) {
        continue;
      }
      // Optional sender filter
      if (senderLow) {
        const senderTxt = _bubbleSenderText(m);
        if (!senderTxt.includes(senderLow) && !txt.includes(senderLow)) {
          continue;
        }
      }

      const hintMatch = (m.innerText || "").match(/[^\r\n]{1,80}\.(?:pdf|docx?|xlsx?|pptx?|csv|txt|zip)/i);
      const hint = hintMatch ? hintMatch[0].trim() : "";

      let btnEl = null;
      const btns = Array.from(m.querySelectorAll('button, div[role="button"]'));
      for (const b of btns) {
        if (isDownloadBtn(b)) {
          btnEl = b;
          break;
        }
      }
      if (!btnEl) {
        const docCard = m.querySelector('[data-testid*="document-thumb"], [title*="Download" i], [aria-label*="Download" i]');
        if (docCard && isElementVisible(docCard)) btnEl = docCard;
      }
      if (!btnEl) continue;

      const cand = { button: btnEl, filenameHint: hint };
      if (!isGeneric && tokens.length > 0) {
        if (tokens.every((t) => txt.includes(t))) {
          return cand;
        }
        if (!fallbackCandidate) fallbackCandidate = cand;
      } else {
        return cand;
      }
    }
    return fallbackCandidate;
  }

  async function openChatExact(targetName, allowContains = false) {
    const readyState = await waitForWhatsAppReady(15000);
    if (!readyState.ready) {
      return { ok: false, error: readyState.error };
    }
    const box = await ensureSearchBox();
    if (!box) {
      return { ok: false, error: "WhatsApp Web search box not found." };
    }
    await clearSidebarSearch(box);
    setEditableText(box, targetName);

    const rows = await pollForSearchRows(2500);
    const targetLow = targetName.toLowerCase();
    let targetRow = null;
    let matchedName = targetName;
    for (const row of rows) {
      const titleEl = queryFirst(SELECTORS.chatTitle, row);
      const dn = (titleEl?.getAttribute("title") || titleEl?.textContent || "").trim();
      if (dn.toLowerCase() === targetLow) {
        targetRow = row;
        matchedName = dn;
        break;
      }
    }
    if (!targetRow && allowContains) {
      for (const row of rows) {
        const titleEl = queryFirst(SELECTORS.chatTitle, row);
        const dn = (titleEl?.getAttribute("title") || titleEl?.textContent || "").trim();
        if (dn && dn.toLowerCase().includes(targetLow)) {
          targetRow = row;
          matchedName = dn;
          break;
        }
      }
    }
    if (!targetRow) {
      await clearSidebarSearch(box);
      return { ok: false, error: `Exact chat '${targetName}' not found in WhatsApp Web sidebar.` };
    }

    clickChatRow(targetRow);

    // Poll up to 3500ms for active chat header TOCTOU match
    const deadline = Date.now() + 3500;
    let activeTitle = "";
    let compose = null;
    const expectedLow = matchedName.toLowerCase();
    while (Date.now() < deadline) {
      await sleep(200);
      activeTitle = getActiveHeaderTitleText();
      compose = queryFirst(SELECTORS.composeBox);
      if (activeTitle && activeTitle.toLowerCase() === expectedLow) {
        break;
      }
    }
    if (!activeTitle || activeTitle.toLowerCase() !== expectedLow) {
      return {
        ok: false,
        error: `DOM TOCTOU abort: active chat header '${activeTitle}' != expected '${matchedName}'.`,
      };
    }
    return { ok: true, activeTitle, compose };
  }

  const DOC_EXT_RE = /\.([a-z0-9]{2,5})$/i;
  const DOC_FILENAME_RE = /([^\r\n•·]{1,120}\.(?:pdf|docx?|xlsx?|pptx?|csv|txt|zip|png|jpe?g|webp))/i;
  const SIZE_TEXT_RE = /\b(\d+(?:\.\d+)?\s*(?:KB|MB|GB|B))\b/i;

  function _isSafeDownloadButton(btn) {
    if (!btn || !isElementVisible(btn)) return false;
    const aria = (btn.getAttribute("aria-label") || btn.getAttribute("title") || "").toLowerCase();
    if (/send|forward|delete|reply|react|star|copy/i.test(aria)) return false;
    if (/download/i.test(aria)) return true;
    if (btn.querySelector('[data-icon*="download" i], [data-icon*="media-download" i], [data-icon*="document" i]')) {
      return true;
    }
    return false;
  }

  function _extractSenderAndTime(bubble) {
    let sender = "";
    let timestamp = "";
    const preEl = bubble.querySelector("[data-pre-plain-text]") || (bubble.hasAttribute("data-pre-plain-text") ? bubble : null);
    if (preEl) {
      const pre = preEl.getAttribute("data-pre-plain-text") || "";
      // Format: "[10:42 am, 23/12/2026] Aarya: "
      const m = pre.match(/^\s*\[([^\]]+)\]\s*([^:]+):\s*$/);
      if (m) {
        timestamp = m[1].trim().slice(0, 40);
        sender = m[2].trim().slice(0, 60);
      }
    }
    if (!sender) {
      const authorEl = bubble.querySelector('span[dir="auto"][aria-label]');
      if (authorEl) {
        sender = (authorEl.textContent || "").trim().slice(0, 60);
      }
    }
    if (!timestamp) {
      const timeEl = bubble.querySelector('[data-testid="msg-meta"] span');
      if (timeEl) {
        timestamp = (timeEl.textContent || "").trim().slice(0, 40);
      }
    }
    return { sender, timestamp };
  }

  function _findBubbleDownloadButton(bubble) {
    const btns = Array.from(bubble.querySelectorAll('button, div[role="button"]'));
    for (const b of btns) {
      if (_isSafeDownloadButton(b)) return b;
    }
    const docCard = bubble.querySelector(
      '[data-testid*="document-thumb"], [title*="Download" i], [aria-label*="Download" i]'
    );
    if (docCard && isElementVisible(docCard)) return docCard;
    return null;
  }

  function _scanGroupMediaItems(limit = 15) {
    const main = document.querySelector("#main");
    if (!main) return [];
    const msgEls = Array.from(
      main.querySelectorAll('div[role="row"], div.message-in, div.message-out, [data-id]')
    ).filter(isElementVisible);

    const items = [];
    const seen = new Set();
    for (let i = msgEls.length - 1; i >= 0 && items.length < limit; i--) {
      const m = msgEls[i];
      const rawText = m.innerText || "";
      const hasDocMarker =
        DOC_FILENAME_RE.test(rawText) ||
        Boolean(m.querySelector('[data-icon*="download" i], [data-icon*="media-download" i], [data-testid*="document-thumb"]'));
      if (!hasDocMarker) continue;

      const btnEl = _findBubbleDownloadButton(m);
      if (!btnEl) continue;

      const fnMatch = rawText.match(DOC_FILENAME_RE);
      const filename = fnMatch ? fnMatch[1].trim().slice(0, 140) : "";
      if (!filename) continue;

      const extMatch = filename.match(DOC_EXT_RE);
      const ext = extMatch ? `.${extMatch[1].toLowerCase()}` : "";
      const sizeMatch = rawText.match(SIZE_TEXT_RE);
      const sizeText = sizeMatch ? sizeMatch[1].trim() : "";
      const { sender, timestamp } = _extractSenderAndTime(m);
      const rawId = m.getAttribute("data-id") || m.closest("[data-id]")?.getAttribute("data-id") || "";
      const itemId = (rawId || `doc_${i}_${filename.slice(0, 40)}`).slice(0, 120);

      const dedupKey = `${itemId}|${filename.toLowerCase()}`;
      if (seen.has(dedupKey)) continue;
      seen.add(dedupKey);

      items.push({
        item_id: itemId,
        filename,
        ext,
        sender,
        timestamp,
        size_text: sizeText,
      });
    }
    return items;
  }

  async function listGroupMedia(groupName, searchHint) {
    const targetGroup = String(groupName || "").trim();
    const hint = String(searchHint || "").trim().slice(0, 80);
    if (!targetGroup) {
      return { ok: false, error: "Missing group_name for list_group_media." };
    }
    let succeeded = false;
    try {
      const opened = await openChatExact(targetGroup, true);
      if (!opened.ok) {
        return opened;
      }
      await sleep(450);

      let items = _scanGroupMediaItems(15);
      if (items.length < 3 && hint) {
        const searchBtn = document.querySelector('#main header button[aria-label*="Search" i]');
        if (searchBtn && isElementVisible(searchBtn)) {
          searchBtn.click();
          await sleep(350);
          const inChatInput = queryFirst(
            ['#side div[contenteditable="true"]', '#side input[type="text"]', '#main input[type="text"]'],
            document
          );
          if (inChatInput) {
            setEditableText(inChatInput, hint);
            await sleep(800);
            const resultRows = Array.from(
              document.querySelectorAll('#side div[role="listitem"], #side div[role="row"]')
            ).filter(isElementVisible);
            if (resultRows.length > 0) {
              clickChatRow(resultRows[0]);
              await sleep(600);
            }
            const extra = _scanGroupMediaItems(15);
            const seenIds = new Set(items.map((x) => `${x.item_id}|${x.filename.toLowerCase()}`));
            for (const ex of extra) {
              const k = `${ex.item_id}|${ex.filename.toLowerCase()}`;
              if (!seenIds.has(k) && items.length < 15) {
                seenIds.add(k);
                items.push(ex);
              }
            }
          }
        }
      }
      succeeded = true;
      return {
        ok: true,
        group_name: opened.activeTitle,
        items,
      };
    } finally {
      if (!succeeded) {
        await clearSidebarSearch(null);
      }
    }
  }

  async function downloadGroupMediaItem(groupName, itemId, expectedFilename) {
    const targetGroup = String(groupName || "").trim();
    const targetId = String(itemId || "").trim();
    const targetFn = String(expectedFilename || "").trim().toLowerCase();
    if (!targetGroup || (!targetId && !targetFn)) {
      return { ok: false, error: "Missing group_name, item_id, or expected_filename." };
    }
    let succeeded = false;
    try {
      const opened = await openChatExact(targetGroup, true);
      if (!opened.ok) {
        return opened;
      }
      await sleep(400);

      const main = document.querySelector("#main");
      if (!main) {
        return { ok: false, error: "WhatsApp Web chat area not found." };
      }

      const msgEls = Array.from(
        main.querySelectorAll('div[role="row"], div.message-in, div.message-out, [data-id]')
      ).filter(isElementVisible);

      let matchedBtn = null;
      let matchedHint = expectedFilename || "";
      for (let i = msgEls.length - 1; i >= 0; i--) {
        const m = msgEls[i];
        const rowId = (m.getAttribute("data-id") || m.closest("[data-id]")?.getAttribute("data-id") || "").trim();
        const rawText = (m.innerText || "").toLowerCase();
        const idMatch = Boolean(targetId && rowId && rowId === targetId);
        const fnMatch = Boolean(targetFn && rawText.includes(targetFn));
        if (!idMatch && !fnMatch) continue;
        const btn = _findBubbleDownloadButton(m);
        if (btn) {
          matchedBtn = btn;
          const fnFound = (m.innerText || "").match(DOC_FILENAME_RE);
          if (fnFound) matchedHint = fnFound[1].trim();
          break;
        }
      }

      if (!matchedBtn) {
        return {
          ok: false,
          error: `Selected document '${expectedFilename || targetId}' is no longer visible in '${targetGroup}'.`,
        };
      }
      matchedBtn.click();
      succeeded = true;
      return {
        ok: true,
        clicked_download: true,
        filename_hint: matchedHint,
        group_name: opened.activeTitle,
      };
    } finally {
      if (!succeeded) {
        await clearSidebarSearch(null);
      }
    }
  }

  async function downloadGroupMedia(groupName, query, expectedExts, senderFilter) {
    const targetGroup = String(groupName || "").trim();
    const cleanedQuery = String(query || "").trim().slice(0, 120);
    const exts = Array.isArray(expectedExts) ? expectedExts.filter(Boolean) : [];
    const extDesc = exts.length > 0 ? exts[0] : "matching";
    if (!targetGroup) {
      return { ok: false, error: "Missing group_name for download." };
    }
    let succeeded = false;
    try {
      const opened = await openChatExact(targetGroup, true);
      if (!opened.ok) {
        return opened;
      }
      await sleep(450);

      let match = _findMatchingDownloadButton(cleanedQuery, exts, senderFilter);
      if (!match) {
        // Try WhatsApp Web's in-chat search icon inside #main header (no key events)
        const searchBtn = document.querySelector('#main header button[aria-label*="Search" i]');
        if (searchBtn && isElementVisible(searchBtn)) {
          searchBtn.click();
          await sleep(350);
          const inChatInput = queryFirst(
            ['#side div[contenteditable="true"]', '#side input[type="text"]', '#main input[type="text"]'],
            document
          );
          if (inChatInput) {
            const searchTerm = (cleanedQuery && !GENERIC_QUERY_RE.test(cleanedQuery))
              ? cleanedQuery
              : (exts[0] || "pptx");
            setEditableText(inChatInput, searchTerm);
            await sleep(900);
            // Click a matching search result row if rendered in #side to jump to it
            const resultRows = Array.from(
              document.querySelectorAll('#side div[role="listitem"], #side div[role="row"]')
            ).filter(isElementVisible);
            for (const r of resultRows) {
              const rtxt = (r.innerText || "").toLowerCase();
              if (exts.length > 0 && !_cardMatchesExts(rtxt, exts)) continue;
              if (senderFilter && !rtxt.includes(String(senderFilter).toLowerCase())) continue;
              clickChatRow(r);
              await sleep(600);
              break;
            }
            match = _findMatchingDownloadButton(cleanedQuery, exts, senderFilter);
          }
        }
      }
      if (!match) {
        return {
          ok: false,
          error: `No matching ${extDesc} document found in '${targetGroup}'.`,
        };
      }
      match.button.click();
      succeeded = true;
      return {
        ok: true,
        clicked_download: true,
        filename_hint: match.filenameHint,
        group_name: opened.activeTitle,
      };
    } finally {
      if (!succeeded) {
        await clearSidebarSearch(null);
      }
    }
  }

  async function attachFileDraft(params) {
    const targetName = String(params?.expected_display_name || "").trim();
    const filename = String(params?.filename || "").trim().slice(0, 160);
    const mimeType = String(params?.mime_type || "application/octet-stream").trim();
    const b64Chunk = String(params?.base64_data || "").replace(/\s+/g, "");
    const transferId = String(params?.transfer_id || "");
    const chunkIndex = Number(params?.chunk_index ?? 0);
    const totalChunks = Number(params?.total_chunks ?? 1);

    if (!targetName || !filename || !b64Chunk) {
      return { ok: false, error: "Missing expected_display_name, filename, or base64_data." };
    }

    let chunksToDecode = [b64Chunk];
    if (totalChunks > 1 && transferId) {
      let buf = _fileChunks.get(transferId);
      if (!buf) {
        buf = new Array(totalChunks).fill(null);
        _fileChunks.set(transferId, buf);
      }
      buf[chunkIndex] = b64Chunk;
      if (chunkIndex < totalChunks - 1) {
        return { ok: true, chunk_received: chunkIndex, total_chunks: totalChunks };
      }
      if (buf.some((c) => c === null)) {
        _fileChunks.delete(transferId);
        return { ok: false, error: "Missing file chunk(s) during transfer." };
      }
      chunksToDecode = buf;
      _fileChunks.delete(transferId);
    }

    const opened = await openChatExact(targetName);
    if (!opened.ok) {
      return opened;
    }

    const compose = opened.compose || queryFirst(SELECTORS.composeBox);
    const targetEl = compose || document.querySelector("#main");
    if (!targetEl) {
      return { ok: false, error: "WhatsApp Web message area not found." };
    }

    let fileObj;
    try {
      const bytes = _decodeChunksToBytes(chunksToDecode);
      fileObj = new File([bytes], filename, { type: mimeType });
    } catch (err) {
      return { ok: false, error: `Failed to decode attachment: ${String(err)}` };
    }

    const dt = new DataTransfer();
    dt.items.add(fileObj);

    // Trigger WhatsApp Web's attachment preview modal ONLY (never click Send)
    try {
      targetEl.focus();
    } catch (_e) {}
    const pasteEvt = new ClipboardEvent("paste", {
      bubbles: true,
      cancelable: true,
      clipboardData: dt,
    });
    const handled = !targetEl.dispatchEvent(pasteEvt);
    if (!handled) {
      const dropTarget = document.querySelector("#main") || targetEl;
      const dropEvt = new DragEvent("drop", {
        bubbles: true,
        cancelable: true,
        dataTransfer: dt,
      });
      dropTarget.dispatchEvent(dropEvt);
    }
    await sleep(300);

    // STOP immediately at preview screen. User clicks Send manually.
    return {
      ok: true,
      draft_attached: true,
      auto_sent: false,
      active_chat: opened.activeTitle,
      filename,
    };
  }

  function replyToAsyncOperation(sendResponse, operation) {
    Promise.resolve().then(operation).then(
      (result) => sendResponse(result),
      (error) => sendResponse({
        ok: false,
        error: `WhatsApp operation failed: ${String(error?.message || error || "unknown error").slice(0, 240)}`,
      }),
    );
    return true;
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || typeof msg !== "object") return false;
    if (msg.cmd === "whatsapp.search_chats") {
      return replyToAsyncOperation(sendResponse, () => searchChats(msg.params?.query, msg.params?.limit));
    }
    if (msg.cmd === "whatsapp.fill_draft") {
      return replyToAsyncOperation(sendResponse, () => fillDraft(msg.params?.chat_id,
        msg.params?.search_alias, msg.params?.expected_display_name,
        msg.params?.expected_snippet, msg.params?.message));
    }
    if (msg.cmd === "whatsapp.list_group_media") {
      return replyToAsyncOperation(sendResponse, () => listGroupMedia(msg.params?.group_name, msg.params?.search_hint));
    }
    if (msg.cmd === "whatsapp.download_group_media_item") {
      return replyToAsyncOperation(sendResponse, () => downloadGroupMediaItem(
        msg.params?.group_name,
        msg.params?.item_id,
        msg.params?.expected_filename
      ));
    }
    if (msg.cmd === "whatsapp.download_group_media") {
      return replyToAsyncOperation(sendResponse, () => downloadGroupMedia(
        msg.params?.group_name,
        msg.params?.query,
        msg.params?.expected_exts,
        msg.params?.sender_filter
      ));
    }
    if (msg.cmd === "whatsapp.attach_file_draft") {
      return replyToAsyncOperation(sendResponse, () => attachFileDraft(msg.params || {}));
    }
    sendResponse({ ok: false, error: `Unsupported WhatsApp content command: ${String(msg.cmd)}` });
    return false;
  });
})();
