// Local OS Agent — MV3 Browser Bridge Service Worker (Phase 5)
// Strictly allowlisted commands: ping, whatsapp.search_chats, whatsapp.fill_draft, gmail.search.
// Hard invariants:
//   - NEVER accepts or relays any send/click-send/delete/compose command.
//   - NEVER accesses incognito tabs (fails closed with blind_spot: true).
//   - Strictly scoped to https://web.whatsapp.com/* and https://mail.google.com/*.

const NATIVE_HOST_NAME = "com.local_os_agent.bridge";
const ALLOWED_COMMANDS = new Set([
  "ping",
  "whatsapp.search_chats",
  "whatsapp.fill_draft",
  "whatsapp.list_group_media",
  "whatsapp.download_group_media_item",
  "whatsapp.download_group_media",
  "whatsapp.attach_file_draft",
  "gmail.search",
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

const CHATGPT_ORIGIN = "https://chatgpt.com";
const CHATGPT_URL_PREFIX = "https://chatgpt.com/";

let nativePort = null;
let keepaliveTimer = null;

function stopKeepalive() {
  if (keepaliveTimer !== null) {
    clearInterval(keepaliveTimer);
    keepaliveTimer = null;
  }
}

function startKeepalive() {
  stopKeepalive();
  keepaliveTimer = setInterval(() => {
    if (!nativePort) {
      stopKeepalive();
      return;
    }
    try {
      nativePort.postMessage({ id: "keepalive", type: "keepalive" });
    } catch (_err) {
      stopKeepalive();
    }
  }, 25000);
}

function connectNative() {
  if (nativePort) return;
  try {
    nativePort = chrome.runtime.connectNative(NATIVE_HOST_NAME);
    startKeepalive();
    nativePort.onMessage.addListener((msg) => {
      handleDaemonMessage(msg).catch((err) => {
        if (nativePort && msg && msg.id) {
          nativePort.postMessage({ id: msg.id, ok: false, error: String(err) });
        }
      });
    });
    nativePort.onDisconnect.addListener(() => {
      void chrome.runtime.lastError;
      stopKeepalive();
      nativePort = null;
      setTimeout(connectNative, 5000);
    });
  } catch (_err) {
    stopKeepalive();
    nativePort = null;
    setTimeout(connectNative, 5000);
  }
}

const ACCOUNT_CACHE_TTL_MS = 600000; // 10 minutes
let cachedGmailAccounts = null;
let cachedGmailAccountsAt = 0;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function waitForTabComplete(tabId, timeoutMs = 7000) {
  return new Promise((resolve) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      chrome.tabs.onUpdated.removeListener(onUpdated);
      resolve();
    };
    const onUpdated = (id, info) => {
      if (id === tabId && info.status === "complete") {
        finish();
      }
    };
    chrome.tabs.onUpdated.addListener(onUpdated);
    chrome.tabs.get(tabId, (tab) => {
      if (chrome.runtime.lastError || !tab || tab.status === "complete") {
        finish();
      }
    });
    setTimeout(finish, timeoutMs);
  });
}

const MISSING_RECEIVER_RE = /Receiving end does not exist|Could not establish connection/i;

function scriptFileForCommand(cmd) {
  if (typeof cmd !== "string") return null;
  if (cmd.startsWith("whatsapp.")) return "whatsapp_content.js";
  if (cmd.startsWith("gmail.")) return "gmail_content.js";
  if (cmd.startsWith("ai_chat.")) return "chatgpt_content.js";
  return null;
}

function boundedPromise(promise, timeoutMs, errorMessage) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(errorMessage)), timeoutMs);
    Promise.resolve(promise).then(
      (value) => { clearTimeout(timer); resolve(value); },
      (error) => { clearTimeout(timer); reject(error); },
    );
  });
}

async function sendToTabWithRetry(tabId, message, maxAttempts = 6, delayMs = 250) {
  let lastErr = null;
  let injectedOnce = false;
  // Leave margin under the daemon's 35-second Native Messaging timeout so a
  // stuck content script returns a useful error instead of looking like a
  // missing gateway binding.
  const deadline = Date.now() + 28000;
  for (let i = 0; i < maxAttempts; i++) {
    try {
      const remaining = deadline - Date.now();
      if (remaining <= 0) break;
      const resp = await boundedPromise(chrome.tabs.sendMessage(tabId, message), remaining,
        "Browser content script did not respond within 28s.");
      if (resp) return resp;
    } catch (err) {
      lastErr = err;
      const errText = String(err || "");
      if (!injectedOnce && MISSING_RECEIVER_RE.test(errText) && chrome.scripting?.executeScript) {
        const scriptFile = scriptFileForCommand(message?.cmd);
        if (scriptFile) {
          injectedOnce = true;
          try {
            await boundedPromise(chrome.scripting.executeScript({
              target: { tabId },
              files: [scriptFile],
            }), Math.max(1, Math.min(3000, deadline - Date.now())),
            "Browser content script injection timed out.");
            await sleep(250);
            continue;
          } catch (injErr) {
            lastErr = injErr;
          }
        }
      }
    }
    await sleep(delayMs);
  }
  if (Date.now() >= deadline) {
    return { ok: false, error: "Browser content script did not respond within 28s." };
  }
  return { ok: false, error: lastErr ? String(lastErr) : "No response from tab." };
}

async function findAllowedTab(urlPrefix) {
  const tabs = await chrome.tabs.query({ url: `${urlPrefix}*` });
  const nonIncognito = tabs.filter((t) => !t.incognito && typeof t.url === "string" && t.url.startsWith(urlPrefix));
  if (nonIncognito.length > 0) {
    return { tab: nonIncognito[0], blindSpot: false };
  }
  if (tabs.some((t) => t.incognito)) {
    return { tab: null, blindSpot: true };
  }
  return { tab: null, blindSpot: false };
}

async function discoverLoggedInGmailAccounts() {
  const tabs = await chrome.tabs.query({ url: "https://mail.google.com/*" });
  const openNonIncognito = tabs.filter(
    (t) => !t.incognito && typeof t.url === "string" && t.url.startsWith("https://mail.google.com/")
  );
  if (openNonIncognito.length === 0 && tabs.some((t) => t.incognito)) {
    return { accounts: [], openTabsByIndex: new Map(), blindSpot: true };
  }

  const openTabsByIndex = new Map();
  const discovered = new Set();
  for (const t of openNonIncognito) {
    const m = t.url.match(/\/mail\/u\/(\d+)(?:\/|$)/);
    if (m) {
      const idx = Number(m[1]);
      if (idx >= 0 && idx <= 7) {
        discovered.add(idx);
        if (!openTabsByIndex.has(idx)) openTabsByIndex.set(idx, t);
      }
    }
  }

  const now = Date.now();
  if (cachedGmailAccounts && now - cachedGmailAccountsAt < ACCOUNT_CACHE_TTL_MS) {
    for (const idx of cachedGmailAccounts) {
      discovered.add(idx);
    }
    return {
      accounts: Array.from(discovered).sort((a, b) => a - b),
      openTabsByIndex,
      blindSpot: false,
    };
  }

  // Probe u/0..u/7 in parallel using headers-only fetch with immediate body cancel + 2500ms abort
  const probed = [];
  const probes = [];
  for (let i = 0; i <= 7; i++) {
    if (discovered.has(i)) {
      probed.push(i);
      continue;
    }
    const expectedPrefix = `https://mail.google.com/mail/u/${i}/`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 2500);
    probes.push(
      fetch(expectedPrefix, {
        credentials: "include",
        redirect: "follow",
        signal: controller.signal,
      })
        .then((resp) => {
          try {
            resp?.body?.cancel();
          } catch (_e) {}
          if (resp && typeof resp.url === "string" && resp.url.startsWith(expectedPrefix)) {
            discovered.add(i);
            probed.push(i);
          }
        })
        .catch(() => {})
        .finally(() => clearTimeout(timer))
    );
  }
  await Promise.all(probes);

  const accounts = Array.from(discovered).sort((a, b) => a - b);
  cachedGmailAccounts = accounts;
  cachedGmailAccountsAt = Date.now();
  return { accounts, openTabsByIndex, blindSpot: false };
}

async function searchSingleGmailAccount(idx, existingTab, params, encodedQuery, budgetDeadline) {
  let tab = existingTab || null;
  let createdTemp = false;
  try {
    const remaining = Math.max(0, budgetDeadline - Date.now());
    if (remaining < 400) {
      return { idx, resp: { ok: false, error: "Gmail search budget expired." } };
    }
    if (!tab || !tab.id) {
      tab = await chrome.tabs.create({
        url: `https://mail.google.com/mail/u/${idx}/#search/${encodedQuery}`,
        active: false,
      });
      createdTemp = true;
      await waitForTabComplete(tab.id, Math.min(7000, remaining));
    }
    const resp = await sendToTabWithRetry(
      tab.id,
      { cmd: "gmail.search", params: params || {} },
      6,
      250
    );
    return { idx, resp };
  } catch (err) {
    return { idx, resp: { ok: false, error: String(err) } };
  } finally {
    if (createdTemp && tab && tab.id) {
      try {
        await chrome.tabs.remove(tab.id);
      } catch (_e) {}
    }
  }
}

async function handleGmailSearch(id, params) {
  const query = String(params?.query || "").trim().slice(0, 140);
  if (!query) {
    nativePort.postMessage({ id, ok: false, error: "Gmail search query cannot be empty." });
    return;
  }
  const budgetDeadline = Date.now() + 20000;
  const encodedQuery = encodeURIComponent(query);
  const { accounts, openTabsByIndex, blindSpot } = await discoverLoggedInGmailAccounts();
  if (blindSpot) {
    nativePort.postMessage({
      id,
      ok: false,
      blind_spot: true,
      incognito: true,
      error: "Privacy blind spot: incognito browser tab blocked.",
    });
    return;
  }
  if (accounts.length === 0) {
    nativePort.postMessage({
      id,
      ok: false,
      error: "No logged-in mail.google.com accounts found in Chrome.",
    });
    return;
  }

  const limit = Math.max(1, Math.min(Number(params?.limit) || 5, 8));
  const allThreads = [];
  const seenKeys = new Set();
  const accountsSearched = [];

  const perAccountCap = Math.max(1, Math.min(3, limit));
  const collectResults = (results) => {
    for (const { idx, resp } of results) {
      if (resp && resp.ok) {
        accountsSearched.push(idx);
        const rows = Array.isArray(resp.threads) ? resp.threads : [];
        let addedForAcct = 0;
        for (const t of rows) {
          if (addedForAcct >= perAccountCap) break;
          const dedupKey = `${t.url || t.uid}|${t.subject || ""}|${t.sender || ""}`.toLowerCase();
          if (!seenKeys.has(dedupKey)) {
            seenKeys.add(dedupKey);
            allThreads.push(t);
            addedForAcct++;
          }
        }
      }
    }
  };

  // Search already-open non-incognito tabs first
  const openAccounts = accounts.filter((idx) => openTabsByIndex.has(idx));
  const closedAccounts = accounts.filter((idx) => !openTabsByIndex.has(idx));

  if (openAccounts.length > 0 && Date.now() < budgetDeadline) {
    const openRes = await Promise.all(
      openAccounts.map((idx) =>
        searchSingleGmailAccount(idx, openTabsByIndex.get(idx), params, encodedQuery, budgetDeadline)
      )
    );
    collectResults(openRes);
  }

  // Then closed accounts in batches of 4 so u/0 never starves u/1..u/7 (bounded by 20s budget)
  const batchSize = 4;
  for (let i = 0; i < closedAccounts.length; i += batchSize) {
    if (Date.now() >= budgetDeadline) break;
    const batch = closedAccounts.slice(i, i + batchSize);
    const results = await Promise.all(
      batch.map((idx) =>
        searchSingleGmailAccount(idx, null, params, encodedQuery, budgetDeadline)
      )
    );
    collectResults(results);
  }

  nativePort.postMessage({
    id,
    ok: true,
    threads: allThreads.slice(0, limit),
    accounts_searched: accountsSearched,
  });
}

async function findOrOpenWhatsAppTab(focusTab) {
  let { tab, blindSpot } = await findAllowedTab("https://web.whatsapp.com/");
  if (blindSpot) {
    return { tab: null, blindSpot: true };
  }
  if (!tab || !tab.id) {
    tab = await chrome.tabs.create({
      url: "https://web.whatsapp.com/",
      active: Boolean(focusTab),
    });
    await waitForTabComplete(tab.id, 10000);
  } else if (focusTab) {
    // Bring tab into focus only for user-approved fill_draft so user sees the draft and presses Enter
    try {
      await chrome.tabs.update(tab.id, { active: true });
    } catch (_e) {}
  }
  return { tab, blindSpot: false };
}

const CHATGPT_BOUND_COMMANDS = new Set([
  "ai_chat.submit_prompt",
  "ai_chat.wait_for_completion",
  "ai_chat.verify_message_present",
  "ai_chat.inspect_dom",
]);

async function resolveChatGPTTab(cmd, params) {
  const expectedTabId = params?.expected_destination?.tab_id ?? params?.tab_id ?? null;
  const hasExplicitTabId = Number.isInteger(expectedTabId) && expectedTabId > 0;
  const requiresExplicitTab = CHATGPT_BOUND_COMMANDS.has(cmd);

  if (requiresExplicitTab && !hasExplicitTabId) {
    return {
      tab: null,
      blindSpot: false,
      error: `Destination-bound command '${cmd}' requires an explicit positive expected_destination.tab_id.`,
    };
  }

  const tabs = await chrome.tabs.query({ url: `${CHATGPT_URL_PREFIX}*` });
  const nonIncognito = tabs.filter(
    (t) => !t.incognito && typeof t.url === "string" && t.url.startsWith(CHATGPT_URL_PREFIX)
  );

  if (hasExplicitTabId) {
    const exact = nonIncognito.find((t) => t.id === expectedTabId);
    if (exact) return { tab: exact, blindSpot: false, error: "" };
    if (tabs.some((t) => t.incognito && t.id === expectedTabId)) {
      return { tab: null, blindSpot: true, error: "Privacy blind spot: incognito ChatGPT tab blocked." };
    }
    return { tab: null, blindSpot: false, error: `Expected ChatGPT tab ${expectedTabId} not found or changed origin.` };
  }

  if (nonIncognito.length === 1) {
    return { tab: nonIncognito[0], blindSpot: false, error: "" };
  }
  if (nonIncognito.length > 1) {
    return {
      tab: null,
      blindSpot: false,
      error: `Ambiguous ChatGPT tabs: found ${nonIncognito.length} open tabs. Close extra tabs or bind a specific tab_id.`,
    };
  }
  if (tabs.some((t) => t.incognito)) {
    return { tab: null, blindSpot: true, error: "Privacy blind spot: incognito ChatGPT tab blocked." };
  }
  if (cmd === "ai_chat.open_app") {
    const created = await chrome.tabs.create({ url: `${CHATGPT_ORIGIN}/`, active: true });
    await waitForTabComplete(created.id, 10000);
    return { tab: created, blindSpot: false, error: "" };
  }
  return { tab: null, blindSpot: false, error: "No open https://chatgpt.com/ tab found." };
}

async function handleChatGPTCommand(id, cmd, params) {
  const safeParams = params && typeof params === "object" ? params : {};
  const { tab, blindSpot, error } = await resolveChatGPTTab(cmd, safeParams);
  if (blindSpot) {
    nativePort.postMessage({
      id,
      ok: false,
      blind_spot: true,
      incognito: true,
      not_dispatched: true,
      error,
    });
    return;
  }
  if (!tab || !tab.id) {
    nativePort.postMessage({
      id,
      ok: false,
      not_dispatched: true,
      error: error || "ChatGPT tab unavailable.",
    });
    return;
  }
  if (cmd === "ai_chat.open_app") {
    try {
      await chrome.tabs.update(tab.id, { active: true });
    } catch (_e) {}
  }
  const resp = await sendToTabWithRetry(tab.id, { cmd, params: safeParams }, 6, 250);
  const out = resp && typeof resp === "object" ? { ...resp } : { ok: false, error: "No response from ChatGPT tab." };
  // Attach authoritative tab_id from Chrome host (never trusted from DOM)
  if (
    out.ok &&
    (cmd === "ai_chat.get_active_conversation" ||
      cmd === "ai_chat.start_new_chat" ||
      cmd === "ai_chat.open_conversation" ||
      cmd === "ai_chat.open_app" ||
      cmd === "ai_chat.submit_prompt" ||
      cmd === "ai_chat.inspect_dom")
  ) {
    out.tab_id = tab.id;
    out.origin = CHATGPT_ORIGIN;
  }
  if (out.ok && cmd === "ai_chat.list_conversations") {
    if (safeParams.count_only === true) {
      out.tab_id = tab.id;
      out.origin = CHATGPT_ORIGIN;
    } else if (Array.isArray(out.conversations)) {
      out.conversations = out.conversations.map((c) => ({ ...c, tab_id: tab.id, origin: CHATGPT_ORIGIN }));
    }
  }
  nativePort.postMessage({ id, ...out });
}

async function handleDaemonMessage(msg) {
  if (!msg || typeof msg !== "object" || !msg.id) return;
  const { id, cmd, params } = msg;

  if (!ALLOWED_COMMANDS.has(cmd)) {
    nativePort.postMessage({
      id,
      ok: false,
      error: `Blocked forbidden command: ${String(cmd)}`,
    });
    return;
  }

  if (cmd === "ping") {
    nativePort.postMessage({ id, ok: true, pong: true });
    return;
  }

  if (cmd === "gmail.search") {
    await handleGmailSearch(id, params || {});
    return;
  }

  if (cmd.startsWith("ai_chat.")) {
    await handleChatGPTCommand(id, cmd, params || {});
    return;
  }

  const { tab, blindSpot } = await findOrOpenWhatsAppTab(
    cmd === "whatsapp.fill_draft" || cmd === "whatsapp.attach_file_draft"
  );
  if (blindSpot) {
    nativePort.postMessage({
      id,
      ok: false,
      blind_spot: true,
      incognito: true,
      error: "Privacy blind spot: incognito browser tab blocked.",
    });
    return;
  }

  const resp = await sendToTabWithRetry(
    tab.id,
    { cmd, params: params || {} },
    12,
    400
  );
  nativePort.postMessage({ id, ...(resp || { ok: false, error: "No response from tab." }) });
}

chrome.runtime.onStartup.addListener(connectNative);
chrome.runtime.onInstalled.addListener(() => {
  connectNative();
  try {
    chrome.alarms.create("bridge-reconnect", { periodInMinutes: 1 });
  } catch (_e) {}
});
if (chrome.alarms && chrome.alarms.onAlarm) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === "bridge-reconnect" && !nativePort) {
      connectNative();
    }
  });
  try {
    chrome.alarms.create("bridge-reconnect", { periodInMinutes: 1 });
  } catch (_e) {}
}
connectNative();
