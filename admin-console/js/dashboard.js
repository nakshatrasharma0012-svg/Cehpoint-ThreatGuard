import {
  apiRequest,
  ensureAuthenticated,
  escapeHtml,
  formatDateTime,
  logoutAdmin,
} from "./api.js";

const globalAlert = document.getElementById("globalAlert");
const pageTitle = document.getElementById("pageTitle");
const pageSubtitle = document.getElementById("pageSubtitle");
const apiHealthPill = document.getElementById("apiHealthPill");
const sidebar = document.getElementById("sidebar");
const mobileMenuBtn = document.getElementById("mobileMenuBtn");
const logoutBtn = document.getElementById("logoutBtn");
const refreshViewBtn = document.getElementById("refreshViewBtn");
const modelNavLink = document.getElementById("modelNavLink");
const overviewModelLink = document.getElementById("overviewModelLink");
const navPendingBadge = document.getElementById("navPendingBadge");

if (window.location.port !== "8000" && !window.location.pathname.startsWith("/admin")) {
  modelNavLink.href = "model.html";
  overviewModelLink.href = "model.html";
}

let currentView = "overview";
let historyPage = 1;
let historyTotal = 0;
const PAGE_SIZE = 15;
let reportsPage = 1;
let reportsTotal = 0;
let activeModalReportId = null;
let hasLoadedOverviewOnce = false;

function showAlert(message, isError = false) {
  globalAlert.textContent = message;
  globalAlert.className = `alert ${isError ? "alert-err" : "alert-ok"}`;
}

function clearAlert() {
  globalAlert.className = "alert hidden";
  globalAlert.textContent = "";
}

function verdictPill(verdict, isSuspicious = false, verdictSource = "ML_MODEL", classification = "") {
  if (verdictSource === "LOCAL_NETWORK" && !isSuspicious) {
    return '<span class="pill pill-cyan">LOCAL NETWORK</span>';
  }
  if (isSuspicious || classification === "SUSPICIOUS") {
    return `<span class="pill pill-yellow">SUSPICIOUS (${escapeHtml(verdict)})</span>`;
  }
  if (verdict === "PHISHING") {
    return '<span class="pill pill-red">PHISHING</span>';
  }
  if (verdict === "SAFE") {
    return '<span class="pill pill-green">SAFE</span>';
  }
  return `<span class="pill pill-grey">${escapeHtml(verdict)}</span>`;
}

function statusPill(status) {
  const map = {
    PENDING: { cls: "pill-yellow", label: "PENDING" },
    REVIEWED: { cls: "pill-cyan", label: "REVIEWED" },
    RESOLVED: { cls: "pill-green", label: "RESOLVED" },
    REJECTED: { cls: "pill-red", label: "DISMISSED" },
    DISMISSED: { cls: "pill-grey", label: "DISMISSED" },
  };
  const cfg = map[status] || { cls: "pill-grey", label: status };
  return `<span class="pill ${cfg.cls}">${escapeHtml(cfg.label)}</span>`;
}

function renderRiskCell(item) {
  if (typeof item.phishing_probability !== "number") {
    const mlNote =
      typeof item.ml_probability === "number"
        ? `<div class="stat-sub">Raw ML: ${(item.ml_probability * 100).toFixed(1)}% (${escapeHtml(item.ml_verdict || "—")})</div>`
        : "";
    const badgeCls = item.verdict_source === "LOCAL_NETWORK" ? "pill-cyan" : "pill-grey";
    return `<span class="pill ${badgeCls}">${escapeHtml(item.verdict_source)}</span>${mlNote}`;
  }
  const pct = (item.phishing_probability * 100).toFixed(1);
  let color = "var(--green)";
  if (item.is_suspicious) color = "var(--amber)";
  else if (item.verdict === "PHISHING") color = "var(--red)";
  return `
    <div class="risk-inline">
      <strong>${pct}%</strong>
      <div class="mini-track">
        <div class="mini-fill" style="width: ${Math.min(100, Math.max(0, Number(pct)))}%; background: ${color};"></div>
      </div>
      <div class="stat-sub">${escapeHtml(item.verdict_source || "ML_MODEL")}</div>
    </div>
  `;
}

function renderVerdictDonut(safeCount, phishingCount, suspiciousCount, total) {
  const safePct = (safeCount / total) * 100;
  const phishPct = (phishingCount / total) * 100;
  const suspPct = (suspiciousCount / total) * 100;
  const radius = 46;
  const circ = 2 * Math.PI * radius;
  const safeLen = (safeCount / total) * circ;
  const phishLen = (phishingCount / total) * circ;
  const suspLen = (suspiciousCount / total) * circ;

  const segments = [
    { label: "Safe", count: safeCount, pct: safePct, cls: "green", color: "#10b981", len: safeLen, offset: 0 },
    { label: "Phishing", count: phishingCount, pct: phishPct, cls: "red", color: "#ef4444", len: phishLen, offset: -safeLen },
    { label: "Suspicious (40%-65%)", count: suspiciousCount, pct: suspPct, cls: "yellow", color: "#f59e0b", len: suspLen, offset: -(safeLen + phishLen) },
  ];

  const circles = segments
    .filter((s) => s.len > 0)
    .map(
      (s) => `
        <circle
          cx="66" cy="66" r="${radius}"
          fill="transparent"
          stroke="${s.color}"
          stroke-width="14"
          stroke-dasharray="${s.len.toFixed(2)} ${circ.toFixed(2)}"
          stroke-dashoffset="${s.offset.toFixed(2)}"
          transform="rotate(-90 66 66)"
        />
      `
    )
    .join("");

  const bars = segments
    .map(
      (r) => `
        <div class="bar-item">
          <div class="bar-meta">
            <span>${escapeHtml(r.label)}</span>
            <strong>${r.count} (${r.pct.toFixed(1)}%)</strong>
          </div>
          <div class="bar-track">
            <div class="bar-fill ${r.cls}" style="width: ${r.pct.toFixed(1)}%"></div>
          </div>
        </div>
      `
    )
    .join("");

  return `
    <div class="overview-grid">
      <div class="donut-wrap">
        <svg class="donut-svg" viewBox="0 0 132 132" aria-label="Verdict distribution chart">
          <circle cx="66" cy="66" r="${radius}" fill="transparent" stroke="rgba(148,163,184,0.14)" stroke-width="14" />
          ${circles}
          <text x="66" y="63" text-anchor="middle" fill="#f1f5f9" font-size="18" font-weight="700">${total}</text>
          <text x="66" y="80" text-anchor="middle" fill="#94a3b8" font-size="10">VERDICTS</text>
        </svg>
        <div class="donut-legend">
          ${segments
            .map(
              (s) => `
                <div class="legend-item">
                  <span class="legend-dot" style="background: ${s.color};"></span>
                  <span>${escapeHtml(s.label)}: <strong>${s.count}</strong></span>
                </div>
              `
            )
            .join("")}
        </div>
      </div>
      <div class="bar-list">${bars}</div>
    </div>
  `;
}

async function refreshHealth() {
  try {
    const health = await apiRequest("/health", { method: "GET", skipAuthRedirect: true });
    if (health && health.status === "ok") {
      apiHealthPill.className = "pill pill-green";
      apiHealthPill.textContent = "API Online";
    } else {
      apiHealthPill.className = "pill pill-yellow";
      apiHealthPill.textContent = "API Degraded";
    }
  } catch {
    apiHealthPill.className = "pill pill-red";
    apiHealthPill.textContent = "API Offline";
  }
}

async function loadOverview() {
  try {
    const stats = await apiRequest("/admin/stats");
    document.getElementById("statTotalChecked").textContent = stats.total_urls_checked;
    document.getElementById("statUniqueUrls").textContent = `${stats.unique_urls_checked} unique URLs`;
    document.getElementById("statPhishing").textContent = stats.total_phishing;
    document.getElementById("statSafe").textContent = stats.total_safe;
    document.getElementById("statSuspicious").textContent = stats.total_suspicious;
    document.getElementById("statPendingReports").textContent = stats.pending_reports;
    document.getElementById("statTotalReports").textContent = `${stats.total_reports} total reports`;
    document.getElementById("statModelVersion").textContent = stats.active_model_version || "Not available";
    document.getElementById("distributionTotalBadge").textContent = `${stats.total_urls_checked} total verdicts`;
    hasLoadedOverviewOnce = true;

    if (stats.pending_reports > 0) {
      navPendingBadge.textContent = String(stats.pending_reports);
      navPendingBadge.classList.remove("hidden");
    } else {
      navPendingBadge.classList.add("hidden");
    }

    const chartEl = document.getElementById("overviewChart");
    if (stats.total_urls_checked === 0) {
      chartEl.innerHTML = '<p class="empty-state">No URL checks recorded in SQLite yet. Run a scan on the public checker to populate telemetry.</p>';
    } else {
      chartEl.innerHTML = renderVerdictDonut(
        stats.total_safe,
        stats.total_phishing,
        stats.total_suspicious,
        stats.total_urls_checked
      );
    }

    const recentChecksBody = document.getElementById("recentChecksBody");
    if (!stats.recent_checks || stats.recent_checks.length === 0) {
      recentChecksBody.innerHTML = '<tr><td colspan="4" class="empty-state">No checks recorded yet.</td></tr>';
    } else {
      recentChecksBody.innerHTML = stats.recent_checks
        .map(
          (item) => `
            <tr>
              <td class="url-cell">${escapeHtml(item.domain)}</td>
              <td>${verdictPill(item.verdict, item.is_suspicious, item.verdict_source, item.classification)}</td>
              <td>${renderRiskCell(item)}</td>
              <td>${escapeHtml(formatDateTime(item.checked_at))}</td>
            </tr>
          `
        )
        .join("");
    }

    const recentReportsBody = document.getElementById("recentReportsBody");
    if (!stats.recent_reports || stats.recent_reports.length === 0) {
      recentReportsBody.innerHTML = '<tr><td colspan="4" class="empty-state">No staff or user reports submitted yet.</td></tr>';
    } else {
      recentReportsBody.innerHTML = stats.recent_reports
        .map(
          (rep) => `
            <tr>
              <td class="url-cell">${escapeHtml(rep.domain)}</td>
              <td>${verdictPill(rep.reported_label)}</td>
              <td>${statusPill(rep.status)}</td>
              <td>${escapeHtml(formatDateTime(rep.created_at))}</td>
            </tr>
          `
        )
        .join("");
    }
  } catch (err) {
    if (!hasLoadedOverviewOnce) {
      ["statTotalChecked", "statPhishing", "statSafe", "statSuspicious", "statPendingReports", "statModelVersion"].forEach((id) => {
        document.getElementById(id).textContent = "Unavailable";
      });
      document.getElementById("overviewChart").innerHTML = '<p class="empty-state">Unable to load verdict telemetry from backend API.</p>';
    }
    throw err;
  }
}

async function loadHistory() {
  const search = document.getElementById("historySearchInput").value.trim();
  const verdict = document.getElementById("historyVerdictFilter").value;
  const params = new URLSearchParams({
    page: String(historyPage),
    page_size: String(PAGE_SIZE),
  });
  if (search) params.set("search", search);
  if (verdict) params.set("verdict", verdict);

  const data = await apiRequest(`/history?${params.toString()}`);
  historyTotal = data.total;
  const tbody = document.getElementById("historyTableBody");

  if (!data.items || data.items.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No matching URL checks recorded in SQLite.</td></tr>';
  } else {
    tbody.innerHTML = data.items
      .map((item) => {
        const reasonsHtml = item.reasons && item.reasons.length
          ? `<div class="reason-list">${item.reasons.map((r) => `<div>&bull; ${escapeHtml(r)}</div>`).join("")}</div>`
          : '<span class="stat-sub">No explanation reasons recorded</span>';
        return `
          <tr>
            <td class="url-cell">
              <div>${escapeHtml(item.url)}</div>
              <div class="stat-sub" style="margin-top: 3px;">Domain: ${escapeHtml(item.domain)}</div>
            </td>
            <td>${verdictPill(item.verdict, item.is_suspicious, item.verdict_source, item.classification)}</td>
            <td>${renderRiskCell(item)}</td>
            <td>${reasonsHtml}</td>
            <td>${escapeHtml(formatDateTime(item.checked_at))}</td>
            <td>
              <button class="btn btn-secondary btn-sm inspect-url-btn" data-url="${escapeHtml(item.url)}" type="button">
                Inspect
              </button>
            </td>
          </tr>
        `;
      })
      .join("");

    document.querySelectorAll(".inspect-url-btn").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const targetUrl = btn.dataset.url;
        await switchView("diagnostics");
        document.getElementById("diagnosticsUrlInput").value = targetUrl;
        await runDiagnosticsForUrl(targetUrl);
      });
    });
  }

  const totalPages = Math.max(1, Math.ceil(historyTotal / PAGE_SIZE));
  document.getElementById("historyPageInfo").textContent = `Page ${historyPage} of ${totalPages} (${historyTotal} total)`;
  document.getElementById("historyPrevBtn").disabled = historyPage <= 1;
  document.getElementById("historyNextBtn").disabled = historyPage >= totalPages;
}

async function loadListsAndCache() {
  const [entries, cacheStats] = await Promise.all([
    apiRequest("/admin/lists"),
    apiRequest("/cache/stats"),
  ]);

  document.getElementById("cacheStatsSummary").innerHTML = `
    <span class="cache-chip">Entries: <strong>${cacheStats.size}/${cacheStats.max_size}</strong></span>
    <span class="cache-chip">TTL: <strong>${cacheStats.ttl_seconds}s</strong></span>
    <span class="cache-chip">Hits: <strong>${cacheStats.hits}</strong></span>
    <span class="cache-chip">Misses: <strong>${cacheStats.misses}</strong></span>
    <span class="cache-chip">Evictions: <strong>${cacheStats.evictions}</strong></span>
  `;

  const allowRows = entries.filter((e) => e.list_type === "ALLOWLIST");
  const blockRows = entries.filter((e) => e.list_type === "BLOCKLIST");
  document.getElementById("allowlistCountBadge").textContent = `${allowRows.length} entries`;
  document.getElementById("blocklistCountBadge").textContent = `${blockRows.length} entries`;

  const renderRows = (rows, emptyText, listLabel) => {
    if (rows.length === 0) {
      return `<tr><td colspan="4" class="empty-state">${emptyText}</td></tr>`;
    }
    return rows
      .map(
        (row) => `
          <tr>
            <td class="url-cell">${escapeHtml(row.pattern)}</td>
            <td>${escapeHtml(row.reason || "No reason provided")}</td>
            <td>${escapeHtml(formatDateTime(row.created_at))}</td>
            <td>
              <button
                class="btn btn-danger btn-sm delete-list-btn"
                data-id="${row.id}"
                data-pattern="${escapeHtml(row.pattern)}"
                data-list="${escapeHtml(listLabel)}"
                type="button"
              >
                Remove
              </button>
            </td>
          </tr>
        `
      )
      .join("");
  };

  document.getElementById("allowlistBody").innerHTML = renderRows(allowRows, "No allowlist entries configured.", "Allowlist");
  document.getElementById("blocklistBody").innerHTML = renderRows(blockRows, "No blocklist entries configured.", "Blocklist");

  document.querySelectorAll(".delete-list-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const pattern = btn.dataset.pattern || `#${btn.dataset.id}`;
      const listName = btn.dataset.list || "policy list";
      if (!window.confirm(`Remove "${pattern}" from the ${listName}? Future URL checks will immediately reflect this policy change.`)) {
        return;
      }
      clearAlert();
      try {
        await apiRequest(`/admin/lists/${btn.dataset.id}`, { method: "DELETE" });
        showAlert(`Removed ${listName.toLowerCase()} entry "${pattern}" (#${btn.dataset.id}).`);
        await loadListsAndCache();
      } catch (err) {
        showAlert(err.message, true);
      }
    });
  });
}

async function loadReports() {
  const search = document.getElementById("reportsSearchInput").value.trim();
  const statusFilter = document.getElementById("reportsStatusFilter").value;
  const params = new URLSearchParams({
    page: String(reportsPage),
    page_size: String(PAGE_SIZE),
  });
  if (search) params.set("search", search);
  if (statusFilter) params.set("status", statusFilter);

  const data = await apiRequest(`/admin/reports?${params.toString()}`);
  reportsTotal = data.total;
  const tbody = document.getElementById("reportsTableBody");

  if (!data.items || data.items.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No reports match the current filter.</td></tr>';
  } else {
    tbody.innerHTML = data.items
      .map(
        (rep) => `
          <tr>
            <td>#${rep.id}</td>
            <td class="url-cell">
              <div>${escapeHtml(rep.url)}</div>
              <div class="stat-sub" style="margin-top: 3px;">${escapeHtml(rep.reporter_note || "No description provided")}</div>
            </td>
            <td>${verdictPill(rep.reported_label)}</td>
            <td>${escapeHtml(rep.reporter_name || "Public / Anonymous")}</td>
            <td>${statusPill(rep.status)}</td>
            <td>${escapeHtml(formatDateTime(rep.created_at))}</td>
            <td>
              <button class="btn btn-secondary btn-sm review-report-btn" data-id="${rep.id}" type="button">
                Review
              </button>
            </td>
          </tr>
        `
      )
      .join("");

    document.querySelectorAll(".review-report-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const found = data.items.find((r) => String(r.id) === String(btn.dataset.id));
        if (found) openReportModal(found);
      });
    });
  }

  const totalPages = Math.max(1, Math.ceil(reportsTotal / PAGE_SIZE));
  document.getElementById("reportsPageInfo").textContent = `Page ${reportsPage} of ${totalPages} (${reportsTotal} total)`;
  document.getElementById("reportsPrevBtn").disabled = reportsPage <= 1;
  document.getElementById("reportsNextBtn").disabled = reportsPage >= totalPages;
}

function openReportModal(report) {
  activeModalReportId = report.id;
  document.getElementById("modalReportId").textContent = report.id;
  document.getElementById("modalReportUrl").textContent = report.url;
  document.getElementById("modalReportMeta").textContent =
    `Suggested Verdict: ${report.reported_label} | Reporter: ${report.reporter_name || "Anonymous"} | Submitted: ${formatDateTime(report.created_at)}`;
  document.getElementById("modalReportNote").textContent = report.reporter_note || "No description provided.";
  document.getElementById("modalStatusSelect").value =
    ["PENDING", "REVIEWED", "RESOLVED", "REJECTED"].includes(report.status) ? report.status : "REVIEWED";
  document.getElementById("modalAdminNotes").value = report.admin_notes || "";
  document.getElementById("reportModal").classList.remove("hidden");
}

function closeReportModal() {
  activeModalReportId = null;
  document.getElementById("reportModal").classList.add("hidden");
}

async function runDiagnosticsForUrl(rawUrl) {
  const card = document.getElementById("diagnosticsResultCard");
  clearAlert();
  try {
    const res = await apiRequest("/admin/diagnostics", {
      method: "POST",
      body: JSON.stringify({ url: rawUrl }),
    });
    document.getElementById("diagUrlSubtitle").textContent = res.normalized_url;
    document.getElementById("diagSourcePill").textContent = `Source: ${res.decision_source}`;

    const rawMlText =
      typeof res.raw_ml_probability === "number"
        ? `${res.raw_ml_verdict} (${(res.raw_ml_probability * 100).toFixed(2)}% phishing prob, class=${res.raw_ml_classification || res.raw_ml_verdict})`
        : "Model unavailable";
    const ruleText = res.applied_rule
      ? `${res.applied_rule.list_type} pattern "${res.applied_rule.pattern}" — ${res.applied_rule.reason || "No reason"}`
      : "None (no allowlist/blocklist match)";

    const summaryRows = [
      ["Submitted URL", res.submitted_url],
      ["Normalized Hostname", `${res.normalized_hostname} (network scope: ${res.network_scope})`],
      ["Raw ML Verdict & Risk Score", rawMlText],
      ["Final Policy Verdict", `${res.final_verdict} (classification: ${res.final_classification})`],
      ["Decision Source", res.decision_source],
      ["Applied Allowlist / Blocklist Rule", ruleText],
    ];
    document.getElementById("diagnosticsSummaryBody").innerHTML = summaryRows
      .map(
        ([k, v]) => `
          <tr>
            <th style="width: 240px;">${escapeHtml(k)}</th>
            <td class="url-cell">${escapeHtml(v)}</td>
          </tr>
        `
      )
      .join("");

    const reasonsList = document.getElementById("diagReasonsList");
    reasonsList.innerHTML = (res.reasons || []).length
      ? res.reasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("")
      : "<li>No explanation reasons generated.</li>";

    const featEntries = Object.entries(res.features || {});
    document.getElementById("diagFeaturesGrid").innerHTML = featEntries
      .map(([k, v]) => `<div><code>${escapeHtml(k)}</code>: <strong>${escapeHtml(v)}</strong></div>`)
      .join("");

    card.classList.remove("hidden");
  } catch (err) {
    showAlert(err.message || "Failed to inspect URL diagnostics.", true);
  }
}

async function switchView(viewName) {
  currentView = viewName;
  clearAlert();
  const meta = {
    overview: {
      title: "Security Overview",
      sub: "Real-time SQLite telemetry, verdict policy enforcement, and analyst triage",
    },
    history: {
      title: "URL Checking History",
      sub: "Search and filter every URL evaluation stored in the verdicts database",
    },
    lists: {
      title: "Allowlist & Blocklist Policy",
      sub: "Manage domain-boundary overrides and inspect in-memory TTL cache state",
    },
    reports: {
      title: "Staff Reports & Review Queue",
      sub: "Submit suspicious links and review escalated URL reports",
    },
    diagnostics: {
      title: "Admin URL Diagnostics",
      sub: "Compare raw ML verdict & risk score against allowlist/blocklist & local network policy layers",
    },
  };
  pageTitle.textContent = meta[viewName]?.title || "Admin Console";
  pageSubtitle.textContent = meta[viewName]?.sub || "";

  document.querySelectorAll(".view-section").forEach((sec) => sec.classList.add("hidden"));
  document.getElementById(`view-${viewName}`).classList.remove("hidden");

  document.querySelectorAll(".nav-link[data-view]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === viewName);
  });

  sidebar.classList.add("collapsed-mobile");
  window.location.hash = viewName;
  await refreshCurrentView();
}

async function refreshCurrentView() {
  try {
    await refreshHealth();
    if (currentView === "overview") await loadOverview();
    else if (currentView === "history") await loadHistory();
    else if (currentView === "lists") await loadListsAndCache();
    else if (currentView === "reports") await loadReports();
  } catch (err) {
    showAlert(err.message || "Failed to load console data.", true);
  }
}

document.querySelectorAll(".nav-link[data-view]").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});

document.querySelectorAll("[data-jump]").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.jump));
});

mobileMenuBtn.addEventListener("click", () => {
  sidebar.classList.toggle("collapsed-mobile");
});

refreshViewBtn.addEventListener("click", refreshCurrentView);
logoutBtn.addEventListener("click", logoutAdmin);

document.getElementById("historyFilterForm").addEventListener("submit", (e) => {
  e.preventDefault();
  historyPage = 1;
  refreshCurrentView();
});

document.getElementById("historyPrevBtn").addEventListener("click", () => {
  if (historyPage > 1) {
    historyPage -= 1;
    refreshCurrentView();
  }
});

document.getElementById("historyNextBtn").addEventListener("click", () => {
  historyPage += 1;
  refreshCurrentView();
});

document.getElementById("allowlistForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  clearAlert();
  try {
    await apiRequest("/admin/lists", {
      method: "POST",
      body: JSON.stringify({
        list_type: "ALLOWLIST",
        pattern: document.getElementById("allowPatternInput").value,
        reason: document.getElementById("allowReasonInput").value.trim() || null,
        added_by: "admin-console",
      }),
    });
    document.getElementById("allowPatternInput").value = "";
    document.getElementById("allowReasonInput").value = "";
    showAlert("Allowlist entry saved.");
    await loadListsAndCache();
  } catch (err) {
    showAlert(err.message, true);
  }
});

document.getElementById("blocklistForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  clearAlert();
  try {
    await apiRequest("/admin/lists", {
      method: "POST",
      body: JSON.stringify({
        list_type: "BLOCKLIST",
        pattern: document.getElementById("blockPatternInput").value,
        reason: document.getElementById("blockReasonInput").value.trim() || null,
        added_by: "admin-console",
      }),
    });
    document.getElementById("blockPatternInput").value = "";
    document.getElementById("blockReasonInput").value = "";
    showAlert("Blocklist entry saved.");
    await loadListsAndCache();
  } catch (err) {
    showAlert(err.message, true);
  }
});

document.getElementById("clearCacheBtn").addEventListener("click", async () => {
  if (!window.confirm("Clear all cached ML prediction results from memory? Next checks will recompute features fresh.")) {
    return;
  }
  clearAlert();
  try {
    const res = await apiRequest("/cache", { method: "DELETE" });
    showAlert(`Cleared ${res.cleared_entries} cached prediction(s).`);
    await loadListsAndCache();
  } catch (err) {
    showAlert(err.message, true);
  }
});

document.getElementById("staffSubmitForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  clearAlert();
  try {
    await apiRequest("/reports", {
      method: "POST",
      body: JSON.stringify({
        url: document.getElementById("staffReportUrl").value,
        reported_label: document.getElementById("staffReportLabel").value,
        reporter_name: document.getElementById("staffReporterName").value.trim() || null,
        reporter_note: document.getElementById("staffReportNote").value.trim() || null,
      }),
    });
    document.getElementById("staffReportUrl").value = "";
    document.getElementById("staffReportNote").value = "";
    showAlert("Staff report submitted with status PENDING.");
    await loadReports();
  } catch (err) {
    showAlert(err.message, true);
  }
});

document.getElementById("reportsFilterForm").addEventListener("submit", (e) => {
  e.preventDefault();
  reportsPage = 1;
  refreshCurrentView();
});

document.getElementById("reportsPrevBtn").addEventListener("click", () => {
  if (reportsPage > 1) {
    reportsPage -= 1;
    refreshCurrentView();
  }
});

document.getElementById("reportsNextBtn").addEventListener("click", () => {
  reportsPage += 1;
  refreshCurrentView();
});

document.getElementById("closeModalBtn").addEventListener("click", closeReportModal);
document.getElementById("reviewReportForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!activeModalReportId) return;
  clearAlert();
  try {
    await apiRequest(`/admin/reports/${activeModalReportId}`, {
      method: "PATCH",
      body: JSON.stringify({
        status: document.getElementById("modalStatusSelect").value,
        admin_notes: document.getElementById("modalAdminNotes").value.trim() || null,
      }),
    });
    showAlert(`Updated report #${activeModalReportId}.`);
    closeReportModal();
    await loadReports();
  } catch (err) {
    showAlert(err.message, true);
  }
});

document.getElementById("diagnosticsForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const rawUrl = document.getElementById("diagnosticsUrlInput").value.trim();
  if (rawUrl) {
    await runDiagnosticsForUrl(rawUrl);
  }
});

(async () => {
  const authed = await ensureAuthenticated();
  if (!authed) return;

  const initialHash = (window.location.hash || "").replace("#", "");
  const validViews = new Set(["overview", "history", "lists", "reports", "diagnostics"]);
  await switchView(validViews.has(initialHash) ? initialHash : "overview");
})();
