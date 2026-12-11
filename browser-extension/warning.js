const DEFAULT_API_BASE_URL = "http://127.0.0.1:8000";

const params = new URLSearchParams(window.location.search);
const targetUrl = params.get("url") || "";
const tabIdParam = params.get("tabId");
const parsedTabId = tabIdParam !== null ? Number(tabIdParam) : null;

const domainText = document.getElementById("domainText");
const riskScoreBox = document.getElementById("riskScoreBox");
const riskScoreText = document.getElementById("riskScoreText");
const sourceText = document.getElementById("sourceText");
const urlText = document.getElementById("urlText");
const reasonsList = document.getElementById("reasonsList");
const backBtn = document.getElementById("backBtn");
const reportToggleBtn = document.getElementById("reportToggleBtn");
const reportPanel = document.getElementById("reportPanel");
const reportForm = document.getElementById("reportForm");
const reportLabel = document.getElementById("reportLabel");
const reportNote = document.getElementById("reportNote");
const reportFeedback = document.getElementById("reportFeedback");
const proceedBtn = document.getElementById("proceedBtn");

function extractDomain(url) {
  try {
    return new URL(url).hostname || "unknown";
  } catch {
    return "unknown";
  }
}

async function loadWarningDetails() {
  const data = await chrome.storage.local.get({
    tabResults: {},
    pendingWarning: null,
  });

  let record = null;
  if (parsedTabId !== null && data.tabResults[String(parsedTabId)]) {
    const tabRec = data.tabResults[String(parsedTabId)];
    if (!targetUrl || tabRec.url === targetUrl) {
      record = tabRec;
    }
  }
  if (!record && data.pendingWarning && (!targetUrl || data.pendingWarning.url === targetUrl)) {
    record = data.pendingWarning;
  }

  const displayUrl = record?.url || targetUrl || "Unknown URL";
  urlText.textContent = displayUrl;
  domainText.textContent = record?.domain || extractDomain(displayUrl);
  sourceText.textContent = record?.verdict_source || "PHISHING_VERDICT";

  if (record && typeof record.phishing_probability === "number") {
    riskScoreBox.classList.remove("hidden");
    riskScoreText.textContent = `${(record.phishing_probability * 100).toFixed(1)}%`;
  } else {
    riskScoreBox.classList.add("hidden");
  }

  reasonsList.innerHTML = "";
  const reasons = Array.isArray(record?.reasons) ? record.reasons : [];
  if (reasons.length > 0) {
    for (const reason of reasons) {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsList.appendChild(li);
    }
  } else {
    const li = document.createElement("li");
    li.textContent = "This URL was flagged as phishing by the backend detection service.";
    reasonsList.appendChild(li);
  }
}

backBtn.addEventListener("click", async () => {
  if (window.history.length > 1) {
    window.history.back();
    return;
  }
  try {
    const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const targetTabId = parsedTabId ?? activeTab?.id;
    if (typeof targetTabId === "number") {
      await chrome.tabs.update(targetTabId, { url: "chrome://newtab" });
    }
  } catch {
    window.close();
  }
});

reportToggleBtn.addEventListener("click", () => {
  reportPanel.classList.toggle("hidden");
});

reportForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!targetUrl) return;

  const { apiBaseUrl = DEFAULT_API_BASE_URL } = await chrome.storage.local.get({
    apiBaseUrl: DEFAULT_API_BASE_URL,
  });
  const baseUrl = apiBaseUrl.trim().replace(/\/+$/, "") || DEFAULT_API_BASE_URL;

  reportFeedback.className = "feedback";
  reportFeedback.textContent = "Submitting report...";

  try {
    const resp = await fetch(`${baseUrl}/reports`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: targetUrl,
        reported_label: reportLabel.value,
        reporter_note: reportNote.value.trim() || "Reported from warning page.",
      }),
    });
    if (!resp.ok) {
      const errJson = await resp.json().catch(() => ({}));
      throw new Error(errJson.detail || `HTTP ${resp.status}`);
    }
    reportFeedback.className = "feedback ok";
    reportFeedback.textContent = "Report saved for admin review.";
    reportNote.value = "";
  } catch (err) {
    reportFeedback.className = "feedback err";
    reportFeedback.textContent = `Failed to submit report: ${err.message}`;
  }
});

proceedBtn.addEventListener("click", async () => {
  if (!targetUrl) return;
  const [activeTab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const targetTabId = parsedTabId ?? activeTab?.id;

  await chrome.runtime.sendMessage({
    type: "ALLOW_TEMPORARY_PROCEED",
    url: targetUrl,
    tabId: targetTabId,
  });
});

loadWarningDetails();
