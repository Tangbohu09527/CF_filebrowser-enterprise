import { getters, mutations, state } from "@/store";
import { globalVars } from "@/utils/constants";
import { getApiPath } from "@/utils/url.js";

export async function validateLogin(isPublicRoute = false) {
  // Use direct fetch to avoid automatic logout on 401
  // Public routes (e.g. /public/share/...) use the public API base path
  const apiPath = getApiPath('users', { id: 'self' }, false, isPublicRoute);
  const res = await fetch(apiPath, {
    credentials: 'same-origin', // Ensure cookies are sent with the request
    headers: {
      "sessionId": state.sessionId,
    }
  });

  if (res.status !== 200) {
    throw new Error(`{"status":${res.status},"message":"${await res.text()}"}`);
  }
  const userInfo = await res.json();
  await mutations.setCurrentUser(userInfo);
  getters.isLoggedIn()
  if (state.user.loginMethod === "proxy") {
    const apiPath = getApiPath("auth/login")
    const res = await fetch(apiPath, {
      method: "POST",
      credentials: 'same-origin', // Ensure cookies are sent and can be set
    });
    const body = await res.text();
    if (res.status !== 200) {
      throw new Error(body);
    }
  }
  return
}

export async function renew() {
  // Cookie-based renewal - no JWT parameter needed
  // Backend reads cookie, validates, and sets new cookie
  const apiPath = getApiPath("auth/renew")
  const res = await fetch(apiPath, {
    method: "POST",
    credentials: 'same-origin', // Cookie is sent automatically, backend renews it
  });
  if (!res.ok) throw new Error('Session renewal unavailable');
}

// Background polls and long-lived hidden tabs must not keep a login alive.
// A failed refresh never replays a file operation or starts a renewal timer.
export function trackWebActivity(doc = document, refresh = renew) {
  const events = ['pointerdown', 'keydown', 'wheel'];
  let next = 0;
  async function active(event) {
    if (!event.isTrusted || doc.hidden || Date.now() < next || globalVars.noAuth ||
        !state.user?.username || state.user.username === 'anonymous' || getters.isShare()) return;
    next = Date.now() + 30 * 60 * 1000;
    try {
      await refresh();
    } catch {
      next = Date.now() + 60 * 1000;
    }
  }
  for (const name of events) doc.addEventListener(name, active, { passive: true, capture: true });
  return () => {
    for (const name of events) doc.removeEventListener(name, active, true);
  };
}

export function generateRandomCode(length) {
  const charset = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  let code = '';
  for (let i = 0; i < length; i++) {
    const randomIndex = Math.floor(Math.random() * charset.length);
    code += charset[randomIndex];
  }

  return code;
}

export async function logout() {
  try {
    const res = await fetch(getApiPath("auth/logout"), {
      method: "POST",
      credentials: 'same-origin'
    });
    if (res.ok) {
      const data = await res.json();
      let logoutUrl = data.logoutUrl;
      // Backend clears the cookie, but frontend does it as fail-safe cleanup
      document.cookie = "filebrowser_quantum_jwt=; expires=Thu, 01 Jan 1970 00:00:01 GMT; path=/";
      mutations.setCurrentUser(null);
      // No need to clear state.jwt - cookie is the source of truth
      if (!logoutUrl) {
        logoutUrl = `${globalVars.baseURL}login`;
      }
      // Add a small delay to ensure cookie deletion completes before redirect
      setTimeout(() => {
        window.location.href = logoutUrl;
      }, 100);
      return; // Stop execution
    } else {
      // Handle potential errors from the API, e.g., res.status 401, 500
      console.error("Logout API call failed:", res.status, res.statusText);
    }
  } catch (e) {
    console.error("An error occurred during logout:", e);
  }
}

// Helper function to retrieve the value of a specific cookie
//function getCookie(name) {
//  return document.cookie
//    .split('; ')
//    .find(row => row.startsWith(name + '='))
//    ?.split('=')[1];
//}

export async function initAuth() {
  if (!getters.isShare()) {
    await validateLogin();
  }
  if (globalVars.recaptcha) {
      await new Promise((resolve) => {
          const check = () => {
              if (typeof window.grecaptcha === "undefined") {
                  setTimeout(check, 100);
              } else {
                  resolve();
              }
          };
          check();
      });
  }
}
