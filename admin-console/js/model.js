import {
  apiRequest,
  ensureAuthenticated,
  escapeHtml,
  formatDateTime,
  logoutAdmin,
} from "./api.js";

const modelAlert = document.getElementById("modelAlert");
const sidebar = document.getElementById("sidebar");

if (window.location.port !== "8000" && !window.location.pathname.startsWith("/admin") && window.location.pathname !== "/model") {
  document.getElementById("backOverviewLink").href = "index.html#overview";
  document.getElementById("backHistoryLink").href = "index.html#history";
  document.getElementById("backListsLink").href = "index.html#lists";
  document.getElementById("backReportsLink").href = "index.html#reports";
  const backDiag = document.getElementById("backDiagnosticsLink");
  if (backDiag) backDiag.href = "index.html#diagnostics";
}

function fmtPct(val) {
  return typeof val === "number" && Number.isFinite(val) ? `${(val * 100).toFixed(2)}%` : "Not available";
}

function fmtText(val, fallback = "Not available") {
  if (val === null || val === undefined || val === "") return fallback;
  return String(val);
}

async function loadModelPage() {
  modelAlert.className = "alert hidden";
  try {
    const data = await apiRequest("/admin/model");
    const versions = Array.isArray(data.versions) ? data.versions : [];
    const activeVersionRow = versions.find((v) => Boolean(v.is_active)) || versions[0] || null;

    const accuracy = typeof data.accuracy === "number" ? data.accuracy : activeVersionRow?.accuracy;
    const precision = typeof data.precision === "number" ? data.precision : activeVersionRow?.precision_score;
    const recall = typeof data.recall === "number" ? data.recall : activeVersionRow?.recall_score;
    const f1Score = typeof data.f1_score === "number" ? data.f1_score : activeVersionRow?.f1_score;

    document.getElementById("metricAccuracy").textContent = fmtPct(accuracy);
    document.getElementById("metricPrecision").textContent = fmtPct(precision);
    document.getElementById("metricRecall").textContent = fmtPct(recall);
    document.getElementById("metricF1").textContent = fmtPct(f1Score);

    const versionName = fmtText(data.version_name || activeVersionRow?.version_name);
    const pillEl = document.getElementById("activeModelPill");
    pillEl.textContent = versionName === "Not available" ? "No Active Version" : versionName;

    const summaryRows = [
      ["Model Artifact", fmtText(data.model_name)],
      ["Active Version", versionName],
      ["Algorithm / Type", fmtText(data.model_type || activeVersionRow?.algorithm)],
      ["Training Date (UTC)", data.trained_at_utc ? formatDateTime(data.trained_at_utc) : "Not available"],
      ["Dataset Size", typeof data.dataset_size === "number" ? `${data.dataset_size.toLocaleString()} URLs` : "Not available"],
      ["Feature Count", typeof data.num_features === "number" ? `${data.num_features} lexical URL features` : "Not available"],
      ["Split Strategy", fmtText(data.split_strategy)],
      [
        "Runtime Stack",
        data.python_version || data.scikit_learn_version
          ? `Python ${data.python_version || "Not available"} / scikit-learn ${data.scikit_learn_version || "Not available"}`
          : "Not available",
      ],
    ];
    document.getElementById("modelSummaryTable").innerHTML = summaryRows
      .map(
        ([k, v]) => `
          <tr>
            <th style="width: 180px;">${escapeHtml(k)}</th>
            <td>${escapeHtml(v)}</td>
          </tr>
        `
      )
      .join("");

    const cm = data.confusion_matrix;
    const cmGrid = document.getElementById("confusionMatrixGrid");
    const cmBadge = document.getElementById("cmSampleBadge");
    if (cm && typeof cm.tn === "number" && typeof cm.fp === "number" && typeof cm.fn === "number" && typeof cm.tp === "number") {
      const totalTest = cm.tn + cm.fp + cm.fn + cm.tp;
      cmBadge.textContent = `${totalTest.toLocaleString()} held-out URLs`;
      cmGrid.innerHTML = `
        <div class="cm-cell cm-good"><strong>${cm.tn}</strong><span>True Negative (Safe &rarr; Safe)</span></div>
        <div class="cm-cell cm-warn"><strong>${cm.fp}</strong><span>False Positive (Safe &rarr; Phishing)</span></div>
        <div class="cm-cell cm-warn"><strong>${cm.fn}</strong><span>False Negative (Phishing &rarr; Safe)</span></div>
        <div class="cm-cell cm-good"><strong>${cm.tp}</strong><span>True Positive (Phishing &rarr; Phishing)</span></div>
      `;
    } else {
      cmBadge.textContent = "Not available";
      cmGrid.innerHTML = '<p class="empty-state">Confusion matrix data is not available.</p>';
    }

    const impEntries = Object.entries(data.feature_importances || {})
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10);
    const impContainer = document.getElementById("featureImportanceBars");
    if (impEntries.length === 0) {
      impContainer.innerHTML = '<p class="empty-state">Feature importance metadata is not available for this model artifact.</p>';
    } else {
      const maxImp = Math.max(...impEntries.map(([, val]) => val), 0.01);
      impContainer.innerHTML = impEntries
        .map(([name, val]) => {
          const widthPct = ((val / maxImp) * 100).toFixed(1);
          return `
            <div class="bar-item">
              <div class="bar-meta">
                <code>${escapeHtml(name)}</code>
                <strong>${(val * 100).toFixed(2)}%</strong>
              </div>
              <div class="bar-track">
                <div class="bar-fill" style="width: ${widthPct}%"></div>
              </div>
            </div>
          `;
        })
        .join("");
    }

    const limList = document.getElementById("limitationsList");
    const limitations = Array.isArray(data.limitations) ? data.limitations : [];
    limList.innerHTML = limitations.length
      ? limitations.map((item) => `<li>${escapeHtml(item)}</li>`).join("")
      : '<li>No documented limitations recorded.</li>';

    const versionsBody = document.getElementById("modelVersionsBody");
    if (versions.length === 0) {
      versionsBody.innerHTML =
        '<tr><td colspan="8" class="empty-state">No registered model versions found in SQLite.</td></tr>';
    } else {
      versionsBody.innerHTML = versions
        .map((ver) => {
          const badge = ver.is_active
            ? '<span class="pill pill-green">ACTIVE</span>'
            : '<span class="pill pill-grey">HISTORICAL</span>';
          return `
            <tr>
              <td>${badge}</td>
              <td class="url-cell">${escapeHtml(ver.version_name)}</td>
              <td>${escapeHtml(ver.algorithm || "Not available")}</td>
              <td>${fmtPct(ver.accuracy)}</td>
              <td>${fmtPct(ver.precision_score)}</td>
              <td>${fmtPct(ver.recall_score)}</td>
              <td>${fmtPct(ver.f1_score)}</td>
              <td>${ver.created_at ? escapeHtml(formatDateTime(ver.created_at)) : "Not available"}</td>
            </tr>
          `;
        })
        .join("");
      if (versions.length === 1) {
        versionsBody.innerHTML +=
          '<tr><td colspan="8" class="stat-sub">Only the active model version is currently registered in SQLite; historical versions appear when new training runs are registered.</td></tr>';
      }
    }
  } catch (err) {
    ["metricAccuracy", "metricPrecision", "metricRecall", "metricF1"].forEach((id) => {
      document.getElementById(id).textContent = "Not available";
    });
    modelAlert.textContent = err.message || "Failed to load model metrics.";
    modelAlert.className = "alert alert-err";
  }
}

document.getElementById("mobileMenuBtn").addEventListener("click", () => {
  sidebar.classList.toggle("collapsed-mobile");
});
document.getElementById("refreshModelBtn").addEventListener("click", loadModelPage);
document.getElementById("logoutBtn").addEventListener("click", logoutAdmin);

(async () => {
  const authed = await ensureAuthenticated();
  if (!authed) return;
  await loadModelPage();
})();
