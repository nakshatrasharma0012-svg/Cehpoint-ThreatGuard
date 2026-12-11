const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";

const els = {
  apiBadge: document.getElementById("apiBadge"),
  statusDot: document.getElementById("statusDot"),
  statusLabel: document.getElementById("statusLabel"),
  domainValue: document.getElementById("domainValue"),
  urlValue: document.getElementById("urlValue"),
  verdictValue: document.getElementById("verdictValue"),
  riskScoreValue: document.getElementById("riskScoreValue"),
  sourceValue: document.getElementById("sourceValue"),
  reasonsList: document.getElementById("reasonsList"),
  lastCheckedValue: document.getElementById("lastCheckedValue"),
  refreshBtn: document.getElementById("refreshBtn"),
  toggleReportBtn: document.getElementById("toggleReportBtn"),
  reportSection: document.getElementById("reportSection"),
  reportForm: document.getElementById("reportForm"),
  reportLabel: document.getElementById("reportLabel"),
  reportNote: document.getElementById("reportNote"),
  cancelReportBtn: document.getElementById("cancelReportBtn"),
  reportMessage: document.getElementById("reportMessage"),
  manualCheckForm: document.getElementById("manualCheckForm"),
  manualUrlInput: document.getElementById("manualUrlInput"),
  protectionToggle: document.getElementById("protectionToggle"),
  settingsForm: document.getElementById("settingsForm"),
  apiBaseUrlInput: document.getElementById("apiBaseUrlInput"),
  settingsMessage: document.getElementById("settingsMessage"),
};

let activeTabId = null;
let currentTargetUrl = "";

function formatTimestamp(isoString) {
  if (!isoString) return "—";
  try {
    return new Date(isoString).toLocaleTimeString();
  } catch {
    return isoString;
  }
}

function setApiBadge(connected, detailText = null) {
  els.apiBadge.classList.remove("api-ok", "api-down", "api-unknown");
  if (connected === true) {
    els.apiBadge.textContent = "API Connected";
    els.apiBadge.classList.add("api-ok");
  } else if (connected === false) {
    els.apiBadge.textContent = detailText || "API Unavailable";
    els.apiBadge.classList.add("api-down");
  } else {
    els.apiBadge.textContent = "Checking...";
    els.apiBadge.classList.add("api-unknown");
  }
}

function renderRecord(record) {
  currentTargetUrl = record.url || "";
  els.domainValue.textContent = record.domain || "—";
  els.urlValue.textContent = record.url || "No active HTTP/HTTPS URL";
  els.lastCheckedValue.textContent = formatTimestamp(record.checkedAt);

  els.statusDot.className = "status-dot";
  const statusMap = {
    SAFE: { dot: "dot-green", text: "Safe" },
    PHISHING: { dot: "dot-red", text: "Phishing Detected" },
    SUSPICIOUS: { dot: "dot-yellow", text: "Suspicious / Uncertain" },
    IGNORED: { dot: "dot-grey", text: "Internal Page (Ignored)" },
    UNABLE_TO_CHECK: { dot: "dot-grey", text: "Unable to Check" },
  };
  const cfg = statusMap[record.uiStatus] || statusMap.UNABLE_TO_CHECK;
  els.statusDot.classList.add(cfg.dot);
  els.statusLabel.textContent = cfg.text;

  els.verdictValue.textContent = record.verdict || "—";
  if (typeof record.phishing_probability === "number") {
    els.riskScoreValue.textContent = `${(record.phishing_probability * 100).toFixed(1)}%`;
  } else if (record.verdict_source === "ALLOWLIST" || record.verdict_source === "BLOCKLIST") {
    els.riskScoreValue.textContent = "Policy";
  } else {
    els.riskScoreValue.textContent = "N/A";
  }

  els.sourceValue.textContent = record.verdict_source || "—";
  setApiBadge(record.apiConnected);

  els.reasonsList.innerHTML = "";
  const reasons = Array.isArray(record.reasons) ? record.reasons : [];
  if (record.error) {
    const li = document.createElement("li");
    li.textContent = record.error;
    els.reasonsList.appendChild(li);
  } else if (reasons.length > 0) {
    for (const reason of reasons) {
      const li = document.createElement("li");
      li.textContent = reason;
      els.reasonsList.appendChild(li);
    }
  } else {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = "No explanation details available.";
    els.reasonsList.appendChild(li);
  }

  const canReport = Boolean(
    record.url && (record.url.startsWith("http://") || record.url.startsWith("https://"))
  );
  els.toggleReportBtn.disabled = !canReport;
}

async function runHealthCheck(apiBaseUrl) {
  const result = await chrome.runtime.sendMessage({ type: "TEST_HEALTH", apiBaseUrl });
  setApiBadge(Boolean(result && result.ok));
  return result;
}

async function checkActiveTab(forceRefresh = false) {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) {
    renderRecord({
      url: "",
      domain: "None",
      uiStatus: "UNABLE_TO_CHECK",
      reasons: ["No active browser tab found."],
      apiConnected: null,
    });
    return;
  }

  activeTabId = tab.id;
  const tabUrl = tab.url || "";

  if (!forceRefresh) {
    const { tabResults = {} } = await chrome.storage.local.get({ tabResults: {} });
    const cachedTabRecord = tabResults[String(activeTabId)];
    if (cachedTabRecord && cachedTabRecord.url === tabUrl) {
      renderRecord(cachedTabRecord);
      await runHealthCheck(els.apiBaseUrlInput.value);
      return;
    }
  }

  els.refreshBtn.disabled = true;
  const result = await chrome.runtime.sendMessage({
    type: "CHECK_URL",
    url: tabUrl,
    tabId: activeTabId,
    redirectOnPhishing: false,
  });
  els.refreshBtn.disabled = false;
  if (result) {
    renderRecord(result);
  }
}

async function initPopup() {
  const settings = await chrome.storage.local.get({
    apiBaseUrl: DEFAULT_API_BASE_URL,
    protectionEnabled: true,
  });
  els.apiBaseUrlInput.value = settings.apiBaseUrl;
  els.protectionToggle.checked = Boolean(settings.protectionEnabled);

  await checkActiveTab(false);
}

els.refreshBtn.addEventListener("click", () => {
  checkActiveTab(true);
});

els.manualCheckForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const manualUrl = els.manualUrlInput.value.trim();
  if (!manualUrl) return;
  const result = await chrome.runtime.sendMessage({
    type: "CHECK_URL",
    url: manualUrl,
    tabId: null,
    redirectOnPhishing: false,
  });
  if (result) {
    renderRecord(result);
  }
});

els.protectionToggle.addEventListener("change", async () => {
  await chrome.storage.local.set({ protectionEnabled: els.protectionToggle.checked });
  els.settingsMessage.className = "feedback ok";
  els.settingsMessage.textContent = els.protectionToggle.checked
    ? "Automatic URL protection enabled."
    : "Automatic URL protection paused.";
});

els.settingsForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const cleaned = els.apiBaseUrlInput.value.trim().replace(/\/+$/, "");
  if (!cleaned) return;
  await chrome.storage.local.set({ apiBaseUrl: cleaned });
  els.apiBaseUrlInput.value = cleaned;

  const health = await runHealthCheck(cleaned);
  if (health && health.ok) {
    els.settingsMessage.className = "feedback ok";
    els.settingsMessage.textContent = "Settings saved and API reachable.";
  } else {
    els.settingsMessage.className = "feedback err";
    els.settingsMessage.textContent = `Saved, but API check failed (${health?.error || "offline"}).`;
  }
});

els.toggleReportBtn.addEventListener("click", () => {
  els.reportSection.classList.toggle("hidden");
  els.reportMessage.textContent = "";
});

els.cancelReportBtn.addEventListener("click", () => {
  els.reportSection.classList.add("hidden");
});

els.reportForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!currentTargetUrl) return;

  const baseUrl = els.apiBaseUrlInput.value.trim().replace(/\/+$/, "") || DEFAULT_API_BASE_URL;
  els.reportMessage.className = "feedback";
  els.reportMessage.textContent = "Submitting report...";

  try {
    const resp = await fetch(`${baseUrl}/reports`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: currentTargetUrl,
        reported_label: els.reportLabel.value,
        reporter_note: els.reportNote.value.trim() || "Submitted from browser extension popup.",
      }),
    });
    if (!resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      throw new Error(errData.detail || `HTTP ${resp.status}`);
    }
    els.reportMessage.className = "feedback ok";
    els.reportMessage.textContent = "Report submitted for admin review.";
    els.reportNote.value = "";
  } catch (err) {
    els.reportMessage.className = "feedback err";
    els.reportMessage.textContent = `Could not submit report: ${err.message}`;
  }
});

initPopup();
