// Shared Admin Console API client using HttpOnly session cookies.
// Never stores admin keys in localStorage or URLs.

const DEFAULT_DEV_API_BASE = "http://127.0.0.1:8000";

export function getApiBaseUrl() {
  // When served directly by FastAPI (/admin/... or /model), use same-origin "".
  const path = window.location.pathname || "";
  if (
    window.location.port === "8000" ||
    path.startsWith("/admin") ||
    path === "/model"
  ) {
    return "";
  }
  // If hosted separately (e.g. python -m http.server 5500), point to local FastAPI.
  const configured = window.sessionStorage.getItem("phishing_api_base_nonsecret");
  return (configured || DEFAULT_DEV_API_BASE).replace(/\/+$/, "");
}

export function setNonSecretApiBaseUrl(url) {
  const cleaned = (url || "").trim().replace(/\/+$/, "");
  if (cleaned) {
    window.sessionStorage.setItem("phishing_api_base_nonsecret", cleaned);
  }
}

export async function apiRequest(path, options = {}) {
  const baseUrl = getApiBaseUrl();
  const headers = {
    ...(options.body ? { "Content-Type": "application/json" } : {}),
    ...(options.headers || {}),
  };

  const response = await fetch(`${baseUrl}${path}`, {
    ...options,
    headers,
    credentials: "include",
  });

  if (response.status === 401 || response.status === 403) {
    if (!options.skipAuthRedirect) {
      const next = encodeURIComponent(window.location.pathname + window.location.hash);
      window.location.href = `${baseUrl ? "" : "/admin/"}login.html?next=${next}`;
    }
  }

  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }

  if (!response.ok) {
    const msg = (data && data.detail) || `Request failed with HTTP ${response.status}`;
    const error = new Error(msg);
    error.status = response.status;
    throw error;
  }

  return data;
}

export async function ensureAuthenticated() {
  try {
    const res = await apiRequest("/admin/session", { method: "GET" });
    return Boolean(res && res.authenticated);
  } catch {
    return false;
  }
}

export async function logoutAdmin() {
  try {
    await apiRequest("/admin/logout", { method: "POST", skipAuthRedirect: true });
  } finally {
    const path = window.location.pathname || "";
    window.location.href = path.startsWith("/admin") || path === "/model"
      ? "/admin/login.html"
      : "login.html";
  }
}

export function escapeHtml(value) {
  const str = value === null || value === undefined ? "" : String(value);
  return str
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function formatDateTime(value) {
  if (!value) return "—";
  try {
    const normalized = value.includes("T") ? value : value.replace(" ", "T") + "Z";
    const dt = new Date(normalized);
    if (Number.isNaN(dt.getTime())) return String(value);
    return dt.toLocaleString();
  } catch {
    return String(value);
  }
}
