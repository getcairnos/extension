// Pure trigger policy for Scheme C: auto-floating exit IP capsule on login pages,
// high-risk/protected sites, or when an exit IP change / pin trip is detected.

const LOGIN_PATH_RE =
  /(^|\/)(login|log-in|signin|sign-in|auth|oauth2?|sso|passport|accounts?|session|signup|sign-up|register|verify|challenge|2fa|mfa)(\/|$)/i;

const LOGIN_SUBDOMAIN_RE = /^(accounts?|login|signin|auth|sso|passport|id)\./i;

export function isLoginLikeUrl(rawUrl) {
  let u;
  try {
    u = new URL(String(rawUrl || ""));
  } catch {
    return false;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return false;
  const host = u.hostname.toLowerCase();
  if (LOGIN_SUBDOMAIN_RE.test(host)) return true;
  const path = (u.pathname || "").toLowerCase();
  if (LOGIN_PATH_RE.test(path)) return true;
  const hash = (u.hash || "").toLowerCase();
  if (hash && LOGIN_PATH_RE.test(hash.replace(/^#!?/, "/"))) return true;
  return false;
}

export function shouldTriggerCapsule({
  url = "",
  inspectResult = null,
  consistency = null,
  hasPasswordField = false,
} = {}) {
  if (!inspectResult || inspectResult.ok !== true) {
    return { trigger: false, priority: "none", reason: "", sticky: false };
  }
  const slot = inspectResult.slot || null;
  const pinTripped = Boolean(slot && String(slot.pin_tripped || "").trim() !== "");
  const status = (consistency && consistency.status) || "";

  // Priority 1 (Highest): exit IP changed or router pin tripped -> sticky alert.
  if (pinTripped || status === "pin_tripped") {
    return { trigger: true, priority: "alert", reason: "pin_tripped", sticky: true };
  }
  if (status === "changed") {
    return { trigger: true, priority: "alert", reason: "ip_changed", sticky: true };
  }

  // Priority 2: router-side protected core guard, AI core domain, or explicit domain-slot rule.
  const guardActive = Boolean(
    inspectResult.protected_core_guard && inspectResult.protected_core_guard.active === true,
  );
  const ruleKind = String((inspectResult.matched_rule && inspectResult.matched_rule.kind) || "").trim();
  if (guardActive) {
    return { trigger: true, priority: "guard", reason: "core_guard", sticky: false };
  }
  if (ruleKind === "ai_core" || ruleKind === "domain_slot_rule") {
    return { trigger: true, priority: "guard", reason: ruleKind, sticky: false };
  }

  // Priority 3: login/auth URL or visible password input on page.
  if (hasPasswordField) {
    return { trigger: true, priority: "login", reason: "password_field", sticky: false };
  }
  if (isLoginLikeUrl(url)) {
    return { trigger: true, priority: "login", reason: "login_url", sticky: false };
  }

  return { trigger: false, priority: "none", reason: "", sticky: false };
}
