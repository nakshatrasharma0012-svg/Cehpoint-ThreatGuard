// Phishing Link Checker - Manifest V3 Background Service Worker
// Sends ONLY the URL string to the configured FastAPI /predict endpoint.
// Never collects passwords, cookies, form inputs, or page HTML.

const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";
const REQUEST_TIMEOUT_MS = 5000;
const BYPASS_TTL_MS = 10 * 60 * 1000; // 10 minutes for explicit user "Proceed Anyway"

const IGNORED_PREFIXES = [
  "chrome://",
  "edge://",
  "about:",
  "chrome-extension://",
  "moz-extension://",
  "devtools://",
  "view-source:",
  "file://",
  "data:",
  "blob:",
];

// Prevent duplicate concurrent checks for the same tab + URL
const inFlightChecks = new Map();

function isIgnorableUrl(url) {
  if (!url || typeof url !== "string") {
    return true;
  }
  const trimmed = url.trim();
  const lower = trimmed.toLowerCase();
  if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
    return true;
  }
  if (IGNORED_PREFIXES.some((prefix) => lower.startsWith(prefix))) {
    return true;
  }
  const warningPrefix = chrome.runtime.getURL("");
  return lower.startsWith(warningPrefix.toLowerCase());
}

function extractDomain(url) {
  try {
    return new URL(url).hostname || "unknown";
  } catch {
    return "unknown";
  }
}

function normalizeApiBaseUrl(rawUrl) {
  const cleaned = (rawUrl || DEFAULT_API_BASE_URL).trim().replace(/\/+$/, "");
  return cleaned || DEFAULT_API_BASE_URL;
}

async function getSettings() {
  const data = await chrome.storage.local.get({
    apiBaseUrl: DEFAULT_API_BASE_URL,
    protectionEnabled: true,
  });
  return {
    apiBaseUrl: normalizeApiBaseUrl(data.apiBaseUrl),
    protectionEnabled: Boolean(data.protectionEnabled),
  };
}

async function isUrlBypassed(url) {
  const { bypassedUrls = {} } = await chrome.storage.local.get({ bypassedUrls: {} });
  const now = Date.now();
  const expiresAt = bypassedUrls[url];

  // Clean up expired entries opportunistically
  let changed = false;
  for (const [key, exp] of Object.entries(bypassedUrls)) {
    if (typeof exp !== "number" || now >= exp) {
      delete bypassedUrls[key];
      changed = true;
    }
  }
  if (changed) {
    await chrome.storage.local.set({ bypassedUrls });
  }

  return typeof expiresAt === "number" && now < expiresAt;
}

async function setTemporaryBypass(url) {
  const { bypassedUrls = {} } = await chrome.storage.local.get({ bypassedUrls: {} });
  bypassedUrls[url] = Date.now() + BYPASS_TTL_MS;
  await chrome.storage.local.set({ bypassedUrls });
}

function classifyUiStatus(apiData) {
  if (!apiData || !apiData.verdict) {
    return "UNABLE_TO_CHECK";
  }
  if (apiData.verdict === "PHISHING") {
    return "PHISHING";
  }
  // Yellow indicator when backend calibration or borderline ML flags uncertainty
  if (
    apiData.classification === "SUSPICIOUS" ||
    apiData.review_required === true ||
    (apiData.verdict_source === "ML_MODEL" &&
      typeof apiData.phishing_probability === "number" &&
      apiData.phishing_probability >= 0.4 &&
      apiData.phishing_probability <= 0.65)
  ) {
    return "SUSPICIOUS";
  }
  return "SAFE";
}

async function updateBadge(tabId, status) {
  if (typeof tabId !== "number" || tabId < 0) {
    return;
  }
  const badgeConfig = {
    SAFE: { text: "OK", color: "#16a34a" },
    PHISHING: { text: "!", color: "#dc2626" },
    SUSPICIOUS: { text: "?", color: "#ca8a04" },
    UNABLE_TO_CHECK: { text: "?", color: "#64748b" },
    IGNORED: { text: "", color: "#64748b" },
  };
  const cfg = badgeConfig[status] || badgeConfig.UNABLE_TO_CHECK;
  try {
    await chrome.action.setBadgeText({ tabId, text: cfg.text });
    if (cfg.text) {
      await chrome.action.setBadgeBackgroundColor({ tabId, color: cfg.color });
    }
  } catch {
    // Tab may already be closed
  }
}

async function saveTabRecord(tabId, record) {
  const { tabResults = {} } = await chrome.storage.local.get({ tabResults: {} });
  if (typeof tabId === "number" && tabId >= 0) {
    tabResults[String(tabId)] = record;
  }
  await chrome.storage.local.set({ tabResults, latestCheck: record });
}

async function fetchWithTimeout(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function checkHealth(apiBaseUrl) {
  const baseUrl = normalizeApiBaseUrl(apiBaseUrl);
  try {
    const resp = await fetchWithTimeout(`${baseUrl}/health`, { method: "GET" });
    if (!resp.ok) {
      return { ok: false, error: `HTTP ${resp.status}` };
    }
    const data = await resp.json();
    return { ok: true, data };
  } catch (err) {
    return { ok: false, error: err.name === "AbortError" ? "Request timed out" : String(err.message || err) };
  }
}

async function checkUrl(url, { tabId = null, redirectOnPhishing = false } = {}) {
  if (isIgnorableUrl(url)) {
    const ignoredRecord = {
      url: url || "",
      domain: "Browser Internal Page",
      uiStatus: "IGNORED",
      verdict: null,
      confidence: null,
      phishing_probability: null,
      verdict_source: null,
      reasons: ["Browser internal and extension pages are automatically ignored."],
      checkedAt: new Date().toISOString(),
      apiConnected: true,
      error: null,
    };
    if (tabId !== null) {
      await updateBadge(tabId, "IGNORED");
      await saveTabRecord(tabId, ignoredRecord);
    }
    return ignoredRecord;
  }

  const dedupKey = `${tabId ?? "manual"}::${url}`;
  if (inFlightChecks.has(dedupKey)) {
    return inFlightChecks.get(dedupKey);
  }

  const task = (async () => {
    const settings = await getSettings();
    const domain = extractDomain(url);

    try {
      const resp = await fetchWithTimeout(`${settings.apiBaseUrl}/predict`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });

      if (!resp.ok) {
        let detail = `Backend returned HTTP ${resp.status}`;
        try {
          const errJson = await resp.json();
          if (errJson && errJson.detail) {
            detail = String(errJson.detail);
          }
        } catch {
          // ignore JSON parse failure
        }
        const failRecord = {
          url,
          domain,
          uiStatus: "UNABLE_TO_CHECK",
          verdict: null,
          confidence: null,
          phishing_probability: null,
          verdict_source: null,
          reasons: [],
          checkedAt: new Date().toISOString(),
          apiConnected: false,
          error: detail,
        };
        if (tabId !== null) {
          await updateBadge(tabId, "UNABLE_TO_CHECK");
          await saveTabRecord(tabId, failRecord);
        }
        return failRecord;
      }

      const data = await resp.json();
      const uiStatus = classifyUiStatus(data);

      const record = {
        url: data.url || url,
        domain: extractDomain(data.url || url),
        uiStatus,
        verdict: data.verdict,
        confidence: typeof data.confidence === "number" ? data.confidence : null,
        phishing_probability:
          typeof data.phishing_probability === "number" ? data.phishing_probability : null,
        verdict_source: data.verdict_source || "ML_MODEL",
        policy_override: data.policy_override || null,
        reasons: Array.isArray(data.reasons) ? data.reasons : [],
        explanation_method: data.explanation_method || null,
        cached: Boolean(data.cached),
        checkedAt: new Date().toISOString(),
        apiConnected: true,
        error: null,
      };

      if (tabId !== null) {
        await updateBadge(tabId, uiStatus);
        await saveTabRecord(tabId, record);
      }

      // Only redirect to warning page when backend explicitly reports PHISHING
      // and the tab is still on the checked URL (avoids interrupting OAuth redirects).
      if (redirectOnPhishing && record.verdict === "PHISHING" && tabId !== null) {
        const bypassed = await isUrlBypassed(record.url);
        if (!bypassed) {
          let stillOnSameUrl = true;
          try {
            const currentTab = await chrome.tabs.get(tabId);
            if (currentTab && currentTab.url && currentTab.url !== url && currentTab.url !== record.url) {
              stillOnSameUrl = false;
            }
          } catch {
            stillOnSameUrl = false;
          }
          if (stillOnSameUrl) {
            await chrome.storage.local.set({ pendingWarning: record });
            const warningUrl =
              `${chrome.runtime.getURL("warning.html")}` +
              `?url=${encodeURIComponent(record.url)}` +
              `&tabId=${encodeURIComponent(String(tabId))}`;
            await chrome.tabs.update(tabId, { url: warningUrl });
          }
        }
      }

      return record;
    } catch (err) {
      const errorMsg =
        err.name === "AbortError"
          ? "Backend API request timed out."
          : "Backend API unavailable. Ensure FastAPI is running.";
      const offlineRecord = {
        url,
        domain,
        uiStatus: "UNABLE_TO_CHECK",
        verdict: null,
        confidence: null,
        phishing_probability: null,
        verdict_source: null,
        reasons: [],
        checkedAt: new Date().toISOString(),
        apiConnected: false,
        error: errorMsg,
      };
      if (tabId !== null) {
        await updateBadge(tabId, "UNABLE_TO_CHECK");
        await saveTabRecord(tabId, offlineRecord);
      }
      return offlineRecord;
    } finally {
      inFlightChecks.delete(dedupKey);
    }
  })();

  inFlightChecks.set(dedupKey, task);
  return task;
}

// Automatically check navigated HTTP/HTTPS pages when protection is enabled
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  const candidateUrl = changeInfo.url || (changeInfo.status === "loading" ? tab.url : null);
  if (!candidateUrl || isIgnorableUrl(candidateUrl)) {
    if (changeInfo.url && isIgnorableUrl(changeInfo.url)) {
      await updateBadge(tabId, "IGNORED");
    }
    return;
  }

  const settings = await getSettings();
  if (!settings.protectionEnabled) {
    return;
  }

  await checkUrl(candidateUrl, { tabId, redirectOnPhishing: true });
});

chrome.tabs.onRemoved.addListener(async (tabId) => {
  const { tabResults = {} } = await chrome.storage.local.get({ tabResults: {} });
  if (Object.prototype.hasOwnProperty.call(tabResults, String(tabId))) {
    delete tabResults[String(tabId)];
    await chrome.storage.local.set({ tabResults });
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || !message.type) {
    return false;
  }

  if (message.type === "CHECK_URL") {
    checkUrl(message.url, {
      tabId: typeof message.tabId === "number" ? message.tabId : null,
      redirectOnPhishing: Boolean(message.redirectOnPhishing),
    }).then(sendResponse);
    return true;
  }

  if (message.type === "ALLOW_TEMPORARY_PROCEED") {
    (async () => {
      await setTemporaryBypass(message.url);
      if (typeof message.tabId === "number") {
        await chrome.tabs.update(message.tabId, { url: message.url });
      }
      sendResponse({ ok: true });
    })();
    return true;
  }

  if (message.type === "TEST_HEALTH") {
    checkHealth(message.apiBaseUrl).then(sendResponse);
    return true;
  }

  return false;
});
