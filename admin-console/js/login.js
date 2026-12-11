import { apiRequest, getApiBaseUrl, setNonSecretApiBaseUrl } from "./api.js";

const loginForm = document.getElementById("loginForm");
const adminKeyInput = document.getElementById("adminKeyInput");
const apiBaseGroup = document.getElementById("apiBaseGroup");
const apiBaseInput = document.getElementById("apiBaseInput");
const loginBtn = document.getElementById("loginBtn");
const loginError = document.getElementById("loginError");

const existingBase = getApiBaseUrl();
if (existingBase && apiBaseGroup) {
  apiBaseGroup.open = true;
  apiBaseInput.value = existingBase;
}

const saveApiUrlBtn = document.getElementById("saveApiUrlBtn");
if (saveApiUrlBtn) {
  saveApiUrlBtn.addEventListener("click", () => {
    setNonSecretApiBaseUrl(apiBaseInput.value.trim());
    loginError.textContent = "Backend API URL saved for this session.";
    loginError.className = "alert alert-ok";
  });
}

function getNextRedirectTarget() {
  const params = new URLSearchParams(window.location.search);
  const next = params.get("next");
  if (next && next.startsWith("/") && !next.startsWith("//")) {
    return next;
  }
  const path = window.location.pathname || "";
  return path.startsWith("/admin") ? "/admin/index.html" : "index.html";
}

// If already authenticated via HttpOnly session cookie, proceed straight to console
(async () => {
  try {
    const res = await apiRequest("/admin/session", {
      method: "GET",
      skipAuthRedirect: true,
    });
    if (res && res.authenticated) {
      window.location.href = getNextRedirectTarget();
    }
  } catch {
    // Stay on login page
  }
})();

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  loginError.className = "alert alert-err hidden";
  loginError.textContent = "";

  if (apiBaseInput && apiBaseInput.value.trim()) {
    setNonSecretApiBaseUrl(apiBaseInput.value.trim());
  }

  const adminKey = adminKeyInput.value;
  if (!adminKey.trim()) {
    loginError.textContent = "Please enter the Admin Access Key.";
    loginError.classList.remove("hidden");
    return;
  }

  loginBtn.disabled = true;
  loginBtn.textContent = "Signing in...";

  try {
    await apiRequest("/admin/login", {
      method: "POST",
      body: JSON.stringify({ admin_key: adminKey }),
      skipAuthRedirect: true,
    });
    adminKeyInput.value = "";
    window.location.href = getNextRedirectTarget();
  } catch (err) {
    loginError.textContent = err.message || "Authentication failed.";
    loginError.classList.remove("hidden");
  } finally {
    loginBtn.disabled = false;
    loginBtn.textContent = "Sign In to Admin Console";
  }
});
