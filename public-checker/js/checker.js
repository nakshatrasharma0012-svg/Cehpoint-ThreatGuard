// Public Phishing Link Checker UI script
// Uses ONLY public endpoints (/health, POST /predict, POST /reports).
// Never requests, reads, or transmits any admin key.

const checkForm = document.getElementById("checkForm");
const urlInput = document.getElementById("urlInput");
const checkUrlBtn = document.getElementById("checkUrlBtn");
const btnSpinner = document.getElementById("btnSpinner");
const btnLabel = document.getElementById("btnLabel");
const errorAlert = document.getElementById("errorAlert");
const apiStatusPill = document.getElementById("apiStatusPill");
const apiStatusText = document.getElementById("apiStatusText");

const resultCard = document.getElementById("resultCard");
const verdictIcon = document.getElementById("verdictIcon");
const verdictTitle = document.getElementById("verdictTitle");
const riskBadge = document.getElementById("riskBadge");
const checkedUrlText = document.getElementById("checkedUrlText");
const riskLevelText = document.getElementById("riskLevelText");
const riskScoreText = document.getElementById("riskScoreText");
const riskMeter = document.getElementById("riskMeter");
const riskMeterFill = document.getElementById("riskMeterFill");
const sourceText = document.getElementById("sourceText");
const reasonsList = document.getElementById("reasonsList");
const cacheNote = document.getElementById("cacheNote");

const toggleReportBtn = document.getElementById("toggleReportBtn");
const reportBox = document.getElementById("reportBox");
const publicReportForm = document.getElementById("publicReportForm");
const reportLabelSelect = document.getElementById("reportLabelSelect");
const reportNoteInput = document.getElementById("reportNoteInput");
const reportStatus = document.getElementById("reportStatus");

let lastCheckedUrl = "";

const ICONS = {
  safe: '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>',
  suspicious: '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>',
  phishing: '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/></svg>',
};

async function loadServiceHealth() {
  try {
    const resp = await fetch("/health");
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    apiStatusPill.classList.remove("online", "degraded", "offline");
    if (data.status === "ok") {
      apiStatusPill.classList.add("online");
      apiStatusText.textContent = "Service Online";
    } else {
      apiStatusPill.classList.add("degraded");
      apiStatusText.textContent = "Service Degraded";
    }
  } catch {
    apiStatusPill.classList.remove("online", "degraded", "offline");
    apiStatusPill.classList.add("offline");
    apiStatusText.textContent = "Service Offline";
  }
}

function classifyDisplayState(data) {
  if (data.verdict_source === "ALLOWLIST") {
    return {
      cardClass: "state-safe",
      badgeClass: "badge-safe",
      badgeText: "SAFE • Allowlisted",
      title: "Safe Link (Allowlisted)",
      riskLevel: "Low Risk",
      meterClass: "low",
      icon: ICONS.safe,
    };
  }
  if (data.verdict_source === "LOCAL_NETWORK") {
    if (data.classification === "SUSPICIOUS" || data.review_required) {
      return {
        cardClass: "state-suspicious",
        badgeClass: "badge-suspicious",
        badgeText: "SUSPICIOUS • Local Host",
        title: "Local Address With Suspicious Indicators",
        riskLevel: "Medium Risk",
        meterClass: "medium",
        icon: ICONS.suspicious,
      };
    }
    return {
      cardClass: "state-safe",
      badgeClass: "badge-safe",
      badgeText: "LOCAL NETWORK",
      title: "Local / Loopback Address (Not Public Web)",
      riskLevel: "Low Risk",
      meterClass: "low",
      icon: ICONS.safe,
    };
  }
  if (data.verdict_source === "BLOCKLIST") {
    return {
      cardClass: "state-phishing",
      badgeClass: "badge-phishing",
      badgeText: "PHISHING • Blocklisted",
      title: "Phishing Risk Blocked",
      riskLevel: "High Risk",
      meterClass: "high",
      icon: ICONS.phishing,
    };
  }

  const prob = data.phishing_probability;
  // Borderline or uncorroborated single-layer scores are surfaced clearly as Suspicious / Uncertain
  if (
    data.classification === "SUSPICIOUS" ||
    data.review_required ||
    (typeof prob === "number" && prob >= 0.4 && prob <= 0.65)
  ) {
    return {
      cardClass: "state-suspicious",
      badgeClass: "badge-suspicious",
      badgeText: `SUSPICIOUS • Review Recommended`,
      title: "Suspicious / Uncertain Link",
      riskLevel: "Medium Risk",
      meterClass: "medium",
      icon: ICONS.suspicious,
    };
  }
  if (data.verdict === "PHISHING") {
    return {
      cardClass: "state-phishing",
      badgeClass: "badge-phishing",
      badgeText: "PHISHING",
      title: "High Phishing Risk Detected",
      riskLevel: "High Risk",
      meterClass: "high",
      icon: ICONS.phishing,
    };
  }
  return {
    cardClass: "state-safe",
    badgeClass: "badge-safe",
    badgeText: "SAFE",
    title: "No Phishing Indicators Detected",
    riskLevel: "Low Risk",
    meterClass: "low",
    icon: ICONS.safe,
  };
}

function renderPrediction(data) {
  lastCheckedUrl = data.url;
  const state = classifyDisplayState(data);

  resultCard.className = `result-card ${state.cardClass}`;
  verdictIcon.innerHTML = state.icon;
  verdictTitle.textContent = state.title;
  riskBadge.className = `badge ${state.badgeClass}`;
  riskBadge.textContent = state.badgeText;

  checkedUrlText.textContent = data.url;
  riskLevelText.textContent = state.riskLevel;

  if (typeof data.phishing_probability === "number") {
    const pct = Math.max(0, Math.min(100, data.phishing_probability * 100));
    riskScoreText.textContent = `${pct.toFixed(1)}%`;
    riskMeter.classList.remove("hidden");
    riskMeterFill.className = `risk-meter-fill ${state.meterClass}`;
    riskMeterFill.style.width = `${Math.max(4, pct)}%`;
  } else if (data.verdict_source === "LOCAL_NETWORK") {
    riskScoreText.textContent = "Local Network";
    riskMeter.classList.add("hidden");
  } else {
    riskScoreText.textContent = "Policy Override";
    riskMeter.classList.add("hidden");
  }

  sourceText.textContent = data.verdict_source || "ML_MODEL";
  cacheNote.textContent = data.cached
    ? "Served from bounded TTL cache • Logged for audit"
    : "Fresh lexical analysis • Logged for audit";

  reasonsList.innerHTML = "";
  const reasons = Array.isArray(data.reasons) ? data.reasons : [];
  if (reasons.length > 0) {
    for (const reason of reasons) {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsList.appendChild(li);
    }
  } else {
    const li = document.createElement("li");
    li.textContent = "No explanation details returned by the API.";
    reasonsList.appendChild(li);
  }

  reportLabelSelect.value = data.verdict === "PHISHING" ? "SAFE" : "PHISHING";
  reportStatus.textContent = "";
  reportBox.classList.add("hidden");
  resultCard.classList.remove("hidden");
}

function setLoading(isLoading) {
  checkUrlBtn.disabled = isLoading;
  btnSpinner.classList.toggle("hidden", !isLoading);
  btnLabel.textContent = isLoading ? "Analyzing..." : "Check URL";
}

async function handleCheckUrl(rawUrl) {
  errorAlert.classList.add("hidden");
  errorAlert.textContent = "";

  const trimmed = (rawUrl || "").trim();
  if (!trimmed) {
    errorAlert.textContent = "Please enter an HTTP or HTTPS URL to check.";
    errorAlert.classList.remove("hidden");
    return;
  }

  setLoading(true);
  try {
    const resp = await fetch("/predict", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: trimmed }),
    });
    const data = await resp.json().catch(() => null);
    if (!resp.ok) {
      let detail = `Request failed with HTTP ${resp.status}`;
      if (data && Array.isArray(data.detail) && data.detail[0]?.msg) {
        detail = data.detail[0].msg;
      } else if (data && typeof data.detail === "string") {
        detail = data.detail;
      }
      throw new Error(detail);
    }
    renderPrediction(data);
  } catch (err) {
    resultCard.classList.add("hidden");
    errorAlert.textContent = err.message || "Unable to reach prediction service.";
    errorAlert.classList.remove("hidden");
  } finally {
    setLoading(false);
  }
}

checkForm.addEventListener("submit", (event) => {
  event.preventDefault();
  handleCheckUrl(urlInput.value);
});

document.querySelectorAll(".sample-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    urlInput.value = chip.dataset.url;
    handleCheckUrl(chip.dataset.url);
  });
});

toggleReportBtn.addEventListener("click", () => {
  reportBox.classList.toggle("hidden");
});

publicReportForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!lastCheckedUrl) return;

  reportStatus.className = "feedback";
  reportStatus.textContent = "Submitting report...";

  try {
    const resp = await fetch("/reports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: lastCheckedUrl,
        reported_label: reportLabelSelect.value,
        reporter_note: reportNoteInput.value.trim() || "Submitted via Public Phishing Checker.",
      }),
    });
    const data = await resp.json().catch(() => null);
    if (!resp.ok) {
      throw new Error((data && data.detail) || `HTTP ${resp.status}`);
    }
    reportStatus.className = "feedback ok";
    reportStatus.textContent = "Report submitted for admin review.";
    reportNoteInput.value = "";
  } catch (err) {
    reportStatus.className = "feedback err";
    reportStatus.textContent = `Could not submit report: ${err.message}`;
  }
});

loadServiceHealth();
