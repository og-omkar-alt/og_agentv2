// Local OS Agent — ChatGPT Content Script (Phase 6)
// Strictly scoped to https://chatgpt.com/*
// Hard invariants:
//   - Validates window.location.origin === "https://chatgpt.com" before EVERY operation.
//   - Generates an unforgeable per-document nonce (changes on document replacement/reload).
//   - Never uses eval, Function, or generic browser/JS execution commands.
//   - Never uses title-only conversation identity validation.
//   - Performs final destination validation and Send click synchronously with NO intervening await.
//   - Never reports submission success merely because text was inserted into the composer.

(() => {
  "use strict";

  const CHATGPT_ORIGIN = "https://chatgpt.com";
  const ALLOWED_COMMANDS = new Set([
    "ai_chat.get_active_conversation",
    "ai_chat.list_conversations",
    "ai_chat.open_app",
    "ai_chat.start_new_chat",
    "ai_chat.open_conversation",
    "ai_chat.submit_prompt",
    "ai_chat.wait_for_completion",
    "ai_chat.verify_message_present",
    "ai_chat.inspect_dom",
  ]);
  const CONVERSATION_PATH_RE = /^\/c\/([A-Za-z0-9_-]{8,128})(?:\/|$)/;

  if (window.__localOsAgentChatGPTBridgeLoaded) {
    return;
  }
  window.__localOsAgentChatGPTBridgeLoaded = true;

  function generateDocumentNonce() {
    if (globalThis.crypto && typeof globalThis.crypto.randomUUID === "function") {
      return globalThis.crypto.randomUUID();
    }
    const bytes = new Uint8Array(16);
    if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === "function") {
      globalThis.crypto.getRandomValues(bytes);
    } else {
      throw new Error("Secure random source unavailable for document nonce.");
    }
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  const DOCUMENT_NONCE = generateDocumentNonce();

  function assertOrigin() {
    if (window.location.origin !== CHATGPT_ORIGIN) {
      throw new Error(`Origin mismatch: expected ${CHATGPT_ORIGIN}, got ${window.location.origin}`);
    }
  }

  function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }

  function isElementVisible(el) {
    if (!el || !el.isConnected) return false;
    const style = window.getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden") return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function getComposer() {
    const selectors = [
      "#prompt-textarea",
      'textarea[name="prompt-textarea"]',
      '[data-testid="prompt-textarea"]',
      'main [contenteditable="true"]',
    ];
    for (const sel of selectors) {
      const el = document.querySelector(sel);
      if (el && isElementVisible(el) && !el.disabled && el.getAttribute("aria-disabled") !== "true") {
        return el;
      }
    }
    return null;
  }

  function getSendButton() {
    const selectors = [
      'button[data-testid="send-button"]',
      'button[aria-label="Send prompt"]',
      'button[aria-label="Send message"]',
    ];
    for (const sel of selectors) {
      const btn = document.querySelector(sel);
      if (btn && isElementVisible(btn)) {
        return btn;
      }
    }
    return null;
  }

  function isGenerating() {
    const stopSelectors = [
      'button[data-testid="stop-button"]',
      'button[aria-label="Stop generating"]',
      'button[aria-label="Stop streaming"]',
    ];
    return stopSelectors.some((sel) => {
      const el = document.querySelector(sel);
      return Boolean(el && isElementVisible(el));
    });
  }

  function getMessageElements(role) {
    const selector = role
      ? `[data-message-author-role="${role}"]`
      : "[data-message-author-role]";
    return Array.from(document.querySelectorAll(selector));
  }

  function readActiveTitle(conversationId) {
    if (conversationId) {
      const link = document.querySelector(`nav a[href*="/c/${conversationId}"]`);
      if (link && link.textContent && link.textContent.trim()) {
        return link.textContent.trim().slice(0, 160);
      }
    }
    const raw = String(document.title || "").replace(/\s*-\s*ChatGPT\s*$/i, "").trim();
    return raw.slice(0, 160);
  }

  function inspectConversationIdentity() {
    assertOrigin();
    const pathname = window.location.pathname || "/";
    const match = pathname.match(CONVERSATION_PATH_RE);
    if (match) {
      const cid = match[1];
      return {
        ok: true,
        app: "chatgpt",
        origin: CHATGPT_ORIGIN,
        document_nonce: DOCUMENT_NONCE,
        conversation_id: cid,
        is_blank_new_chat: false,
        title: readActiveTitle(cid),
      };
    }

    const composer = getComposer();
    const msgCount = getMessageElements(null).length;
    if ((pathname === "/" || pathname === "") && composer && msgCount === 0) {
      return {
        ok: true,
        app: "chatgpt",
        origin: CHATGPT_ORIGIN,
        document_nonce: DOCUMENT_NONCE,
        conversation_id: "",
        is_blank_new_chat: true,
        title: "New chat",
      };
    }

    return {
      ok: false,
      error: `Unable to verify ChatGPT conversation state at path '${pathname}'.`,
      origin: CHATGPT_ORIGIN,
      document_nonce: DOCUMENT_NONCE,
    };
  }

  function inspectConversationIdentitySummary() {
    assertOrigin();
    const pathname = window.location.pathname || "/";
    if (CONVERSATION_PATH_RE.test(pathname)) {
      return {
        ok: true,
        origin: CHATGPT_ORIGIN,
        document_nonce: DOCUMENT_NONCE,
        is_blank_new_chat: false,
      };
    }

    const composer = getComposer();
    const msgCount = getMessageElements(null).length;
    if ((pathname === "/" || pathname === "") && composer && msgCount === 0) {
      return {
        ok: true,
        origin: CHATGPT_ORIGIN,
        document_nonce: DOCUMENT_NONCE,
        is_blank_new_chat: true,
      };
    }

    return {
      ok: false,
      error: "Unable to verify ChatGPT conversation state.",
      origin: CHATGPT_ORIGIN,
      document_nonce: DOCUMENT_NONCE,
    };
  }

  function matchesExpectedDestination(identity, expected) {
    if (!identity || !identity.ok) {
      return { ok: false, error: identity?.error || "Active conversation identity could not be verified." };
    }
    if (!expected || typeof expected !== "object") {
      return { ok: false, error: "Missing expected destination identity." };
    }
    if (String(expected.origin || "") !== CHATGPT_ORIGIN) {
      return { ok: false, error: "Expected origin mismatch." };
    }
    if (!expected.document_nonce || String(expected.document_nonce) !== DOCUMENT_NONCE) {
      return { ok: false, error: "Document identity changed or nonce mismatch." };
    }
    const expectBlank = Boolean(expected.is_blank_new_chat);
    const expectCid = String(expected.conversation_id || "").trim();
    if (expectBlank) {
      if (expectCid) {
        return { ok: false, error: "Ambiguous destination: both blank-new-chat and conversation_id provided." };
      }
      if (!identity.is_blank_new_chat || identity.conversation_id) {
        return { ok: false, error: "Destination is no longer a verified blank new chat." };
      }
      return { ok: true };
    }
    if (!expectCid) {
      return { ok: false, error: "Missing expected conversation_id for non-blank destination." };
    }
    if (identity.is_blank_new_chat || identity.conversation_id !== expectCid) {
      return {
        ok: false,
        error: `Conversation ID mismatch: expected '${expectCid}', got '${identity.conversation_id || "(blank)"}'.`,
      };
    }
    return { ok: true };
  }

  function handleListConversations(params) {
    assertOrigin();
    const links = Array.from(document.querySelectorAll('nav a[href*="/c/"]'));
    if (params?.count_only === true) {
      const seen = new Set();
      for (const a of links) {
        const href = a.getAttribute("href") || "";
        const m = href.match(/\/c\/([A-Za-z0-9_-]{8,128})(?:[/?#]|$)/);
        if (!m) continue;
        seen.add(m[1]);
        if (seen.size >= 50) break;
      }
      return { ok: true, conversation_count: Math.min(seen.size, 50) };
    }
    const query = String(params?.query || "").trim().toLowerCase();
    const seen = new Set();
    const items = [];
    for (const a of links) {
      const href = a.getAttribute("href") || "";
      const m = href.match(/\/c\/([A-Za-z0-9_-]{8,128})(?:[/?#]|$)/);
      if (!m) continue;
      const cid = m[1];
      if (seen.has(cid)) continue;
      const title = String(a.textContent || "").trim().slice(0, 160);
      if (query && !title.toLowerCase().includes(query)) continue;
      seen.add(cid);
      items.push({
        conversation_id: cid,
        title: title || cid,
        app: "chatgpt",
        origin: CHATGPT_ORIGIN,
        document_nonce: DOCUMENT_NONCE,
        is_blank_new_chat: false,
      });
      if (items.length >= 20) break;
    }
    return { ok: true, conversations: items };
  }

  async function handleStartNewChat() {
    assertOrigin();
    const newChatSelectors = [
      'a[data-testid="create-new-chat-button"]',
      'button[data-testid="create-new-chat-button"]',
      'a[aria-label="New chat"]',
      'button[aria-label="New chat"]',
    ];
    let trigger = null;
    for (const sel of newChatSelectors) {
      const el = document.querySelector(sel);
      if (el && isElementVisible(el)) {
        trigger = el;
        break;
      }
    }
    if (!trigger) {
      const already = inspectConversationIdentity();
      if (already.ok && already.is_blank_new_chat) {
        return already;
      }
      return { ok: false, error: "Could not locate ChatGPT 'New chat' button." };
    }
    trigger.click();

    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      await sleep(120);
      const ident = inspectConversationIdentity();
      if (ident.ok && ident.is_blank_new_chat) {
        return ident;
      }
    }
    return { ok: false, error: "Timed out waiting for verified blank new ChatGPT chat state." };
  }

  async function handleOpenConversation(params) {
    assertOrigin();
    const targetId = String(params?.conversation_id || "").trim();
    if (!targetId || !/^[A-Za-z0-9_-]{8,128}$/.test(targetId)) {
      return { ok: false, error: "Invalid or missing conversation_id." };
    }
    const link = Array.from(document.querySelectorAll('nav a[href*="/c/"]')).find((a) => {
      const href = a.getAttribute("href") || "";
      const m = href.match(/\/c\/([A-Za-z0-9_-]{8,128})(?:[/?#]|$)/);
      return Boolean(m && m[1] === targetId);
    });
    if (!link) {
      return { ok: false, error: `Conversation '${targetId}' not found in sidebar.` };
    }
    link.click();

    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      await sleep(120);
      const ident = inspectConversationIdentity();
      if (ident.ok && !ident.is_blank_new_chat && ident.conversation_id === targetId) {
        return ident;
      }
    }
    return { ok: false, error: `Timed out waiting for conversation '${targetId}' to become active.` };
  }

  function setComposerText(composer, text) {
    composer.focus();
    const tag = String(composer.tagName || "").toUpperCase();
    if (tag === "TEXTAREA" || tag === "INPUT") {
      const setter = Object.getOwnPropertyDescriptor(
        window.HTMLTextAreaElement.prototype,
        "value"
      )?.set;
      if (setter && tag === "TEXTAREA") {
        setter.call(composer, text);
      } else {
        composer.value = text;
      }
      composer.dispatchEvent(new Event("input", { bubbles: true }));
      composer.dispatchEvent(new Event("change", { bubbles: true }));
      return;
    }
    // contenteditable composer (ProseMirror)
    composer.textContent = text;
    composer.dispatchEvent(new InputEvent("input", { bubbles: true, inputType: "insertText", data: text }));
  }

  async function handleSubmitPrompt(params) {
    assertOrigin();
    const text = String(params?.text || "");
    const expected = params?.expected_destination;
    if (!text.trim()) {
      return { ok: false, not_dispatched: true, error: "Prompt text cannot be empty." };
    }

    // 1. Pre-insert destination verification
    const initialIdent = inspectConversationIdentity();
    const initialCheck = matchesExpectedDestination(initialIdent, expected);
    if (!initialCheck.ok) {
      return { ok: false, not_dispatched: true, error: initialCheck.error };
    }

    // 2. Verify composer exists and is usable
    const composer = getComposer();
    if (!composer) {
      return { ok: false, not_dispatched: true, error: "ChatGPT composer is missing or disabled." };
    }

    const beforeUserTurns = getMessageElements("user").length;
    setComposerText(composer, text);

    // 3. Final SYNCHRONOUS revalidation + Send click with NO intervening await
    let sendAttempted = false;
    try {
      assertOrigin();
      const finalIdent = inspectConversationIdentity();
      const finalCheck = matchesExpectedDestination(finalIdent, expected);
      if (!finalCheck.ok) {
        return { ok: false, not_dispatched: true, error: `Aborted before Send: ${finalCheck.error}` };
      }
      const finalComposer = getComposer();
      if (!finalComposer) {
        return { ok: false, not_dispatched: true, error: "Aborted before Send: composer disappeared." };
      }
      const sendBtn = getSendButton();
      if (!sendBtn || sendBtn.disabled || sendBtn.getAttribute("aria-disabled") === "true") {
        return { ok: false, not_dispatched: true, error: "Aborted before Send: Send button unavailable or disabled." };
      }
      sendAttempted = true;
      sendBtn.click();
    } catch (err) {
      return {
        ok: false,
        not_dispatched: !sendAttempted,
        uncertain: sendAttempted,
        error: String(err),
      };
    }

    // 4. Verify message turn appeared AND a concrete non-blank conversation ID is established.
    const excerpt = text.trim().slice(0, 60).toLowerCase();
    const expectBlank = Boolean(expected.is_blank_new_chat);
    const expectCid = String(expected.conversation_id || "").trim();
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      await sleep(150);
      const postIdent = inspectConversationIdentity();
      if (!postIdent.ok || postIdent.origin !== CHATGPT_ORIGIN || postIdent.document_nonce !== DOCUMENT_NONCE) {
        return {
          ok: false,
          uncertain: true,
          error: "Outcome uncertain: origin or document identity changed after Send.",
        };
      }
      const userEls = getMessageElements("user");
      const newTurn = userEls.length > beforeUserTurns;
      const lastUserText = userEls.length > 0 ? String(userEls[userEls.length - 1].innerText || "").toLowerCase() : "";
      const messageVerified = newTurn && lastUserText.includes(excerpt);
      const hasConcreteId = !postIdent.is_blank_new_chat && Boolean(postIdent.conversation_id);
      if (hasConcreteId && !expectBlank && postIdent.conversation_id !== expectCid) {
        return {
          ok: false,
          uncertain: true,
          error: `Outcome uncertain: conversation ID changed after Send (expected '${expectCid}', got '${postIdent.conversation_id}').`,
        };
      }
      if (messageVerified && hasConcreteId) {
        return {
          ok: true,
          submitted: true,
          verified: true,
          origin: CHATGPT_ORIGIN,
          document_nonce: DOCUMENT_NONCE,
          conversation_id: postIdent.conversation_id,
          is_blank_new_chat: false,
          title: postIdent.title || "",
        };
      }
    }
    return {
      ok: false,
      uncertain: true,
      error: "Outcome uncertain: Send was clicked, but verified user message and concrete conversation ID were not confirmed.",
    };
  }

  function matchesReadbackDestination(identity, expected) {
    if (!identity || !identity.ok) {
      return { ok: false, error: identity?.error || "Active conversation identity could not be verified." };
    }
    if (!expected || typeof expected !== "object") {
      return { ok: false, error: "Missing expected destination identity for readback." };
    }
    if (String(expected.origin || "") !== CHATGPT_ORIGIN) {
      return { ok: false, error: "Expected origin mismatch during readback." };
    }
    if (!expected.document_nonce || String(expected.document_nonce) !== DOCUMENT_NONCE) {
      return { ok: false, error: "Document identity changed or nonce mismatch during readback." };
    }
    if (Boolean(expected.is_blank_new_chat)) {
      return { ok: false, error: "Blank new chat destination cannot authorize reading message content." };
    }
    const expectCid = String(expected.conversation_id || "").trim();
    if (!expectCid) {
      return { ok: false, error: "Missing expected conversation_id during readback." };
    }
    if (identity.is_blank_new_chat || identity.conversation_id !== expectCid) {
      return {
        ok: false,
        error: `Readback conversation ID mismatch: expected '${expectCid}', got '${identity.conversation_id || "(blank)"}'.`,
      };
    }
    return { ok: true };
  }

  async function handleWaitForCompletion(params) {
    assertOrigin();
    const expected = params?.expected_destination;
    const initCheck = matchesReadbackDestination(inspectConversationIdentity(), expected);
    if (!initCheck.ok) {
      return { ok: false, completed: false, response_text: "", error: initCheck.error };
    }

    const timeoutSec = Math.max(1, Math.min(Number(params?.timeout_sec) || 25, 25));
    const deadline = Date.now() + timeoutSec * 1000;
    let lastText = "";
    let stableReads = 0;

    while (Date.now() < deadline) {
      await sleep(300);
      const pollCheck = matchesReadbackDestination(inspectConversationIdentity(), expected);
      if (!pollCheck.ok) {
        return {
          ok: false,
          completed: false,
          response_text: "",
          error: `Aborted during generation: ${pollCheck.error}`,
        };
      }
      const assistants = getMessageElements("assistant");
      const latest = assistants.length > 0 ? String(assistants[assistants.length - 1].innerText || "").trim() : "";
      const generating = isGenerating();
      if (!generating && latest) {
        if (latest === lastText) {
          stableReads += 1;
          if (stableReads >= 2) {
            return { ok: true, completed: true, response_text: latest };
          }
        } else {
          lastText = latest;
          stableReads = 1;
        }
      } else {
        stableReads = 0;
        if (latest) lastText = latest;
      }
    }
    return {
      ok: false,
      completed: false,
      response_text: "",
      error: "Timed out waiting for ChatGPT response completion.",
    };
  }

  function handleVerifyMessagePresent(params) {
    assertOrigin();
    const expected = params?.expected_destination;
    const check = matchesReadbackDestination(inspectConversationIdentity(), expected);
    if (!check.ok) {
      return { ok: false, present: false, error: check.error };
    }
    const excerpt = String(params?.text_excerpt || "").trim().toLowerCase();
    if (!excerpt) {
      return { ok: false, present: false, error: "Empty text_excerpt." };
    }
    const turns = getMessageElements(null);
    const present = turns.some((el) => String(el.innerText || "").toLowerCase().includes(excerpt));
    return { ok: true, present };
  }

  function handleInspectDom() {
    assertOrigin();
    const sidebarLinks = document.querySelectorAll('nav a[href*="/c/"]');
    const sidebarCount = Math.min(sidebarLinks.length, 50);
    return {
      ok: true,
      origin: CHATGPT_ORIGIN,
      document_nonce: DOCUMENT_NONCE,
      selectors: {
        prompt_textarea: Boolean(document.querySelector("#prompt-textarea")),
        send_button: Boolean(document.querySelector('button[data-testid="send-button"]')),
        message_author_role: Boolean(document.querySelector("[data-message-author-role]")),
        sidebar_links: sidebarCount > 0,
      },
      sidebar_link_count: sidebarCount,
    };
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || typeof msg !== "object" || !ALLOWED_COMMANDS.has(msg.cmd)) {
      return false;
    }
    (async () => {
      assertOrigin();
      const params = msg.params && typeof msg.params === "object" ? msg.params : {};
      switch (msg.cmd) {
        case "ai_chat.get_active_conversation":
          return params?.identity_summary_only === true
            ? inspectConversationIdentitySummary()
            : inspectConversationIdentity();
        case "ai_chat.list_conversations":
          return handleListConversations(params);
        case "ai_chat.open_app":
          return inspectConversationIdentity();
        case "ai_chat.start_new_chat":
          return await handleStartNewChat();
        case "ai_chat.open_conversation":
          return await handleOpenConversation(params);
        case "ai_chat.submit_prompt":
          return await handleSubmitPrompt(params);
        case "ai_chat.wait_for_completion":
          return await handleWaitForCompletion(params);
        case "ai_chat.verify_message_present":
          return handleVerifyMessagePresent(params);
        case "ai_chat.inspect_dom":
          return handleInspectDom();
        default:
          return { ok: false, error: `Unsupported ChatGPT command: ${String(msg.cmd)}` };
      }
    })()
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: String(err) }));
    return true;
  });
})();
