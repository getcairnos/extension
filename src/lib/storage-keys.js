// Single Source of Truth for all chrome.storage.local and chrome.storage.session keys (ADR-008 / ADR-076 / ADR-087).
// Every module across background, popup, options, and lib MUST import keys from here
// rather than duplicating string literals.

// Pairing & auth (chrome.storage.local / chrome.storage.session)
export const PAIRING_STORAGE_KEY = "pairing";
export const LAST_ROUTER_ORIGIN_KEY = "lastRouterOrigin";
export const INSTANCE_ID_KEY = "instance_id";
export const PENDING_PAIR_KEY = "pending_pair_v1";
export const PENDING_PAIR_NOTICE_KEY = "pending_pair_notice";
export const REINHERIT_401_COOLDOWN_KEY = "pairing:reinherit_401_last_at";

// Notifications & per-tab session caches
export const NOTIF_STORAGE_KEY = "notifications:latest";
export const NOTIF_PREF_KEY = "notifPrefs:v1";
export const SLOW_TAB_PREFIX = "slow:";
export const DIRECT_ANOMALY_PREFIX = "direct_anomaly:";
export const INSPECT_CACHE_PREFIX = "inspect:";
export const CONSISTENCY_CACHE_PREFIX = "consistency:";

// Router capability handshake
export const HANDSHAKE_CACHE_KEY = "router:handshake";

// Preferences & OEM branding
export const THEME_PREF_KEY = "cairn_theme_v1";
export const LAST_SYNCED_ROUTER_THEME_KEY = "cairn_last_synced_router_theme_v1";
export const BRANDING_CACHE_KEY = "cairn_branding_v1";
export const BRANDING_PROBE_MISS_KEY = "cairn_branding_probe_miss_v1";
export const WEBRTC_GUARD_PREF_KEY = "webrtc:guard_pref";
export const EXIT_HISTORY_KEY = "exit_ip_history_v1";
export const AUTO_CAPSULE_PREF_KEY = "auto_capsule_pref_v1";

// Pre-flight guard
export const GUARD_PROTECTED_CACHE_KEY = "guard_protected_list_v1";
export const GUARD_ALLOW_ONCE_KEY = "guard_allow_once_v1";
export const GUARD_PREF_KEY = "guard_preflight_pref_v1";
export const GUARD_DIAG_RESULT_KEY = "guard_last_diag_v1";

// Zero-Injection AI Vault Shield
export const AI_VAULT_SETTINGS_KEY = "ai_vault_settings_v1";
export const AI_VAULT_EXIT_PROFILE_CACHE_KEY = "ai_vault_exit_profile_v1";
export const AI_VAULT_EXT_SCAN_CACHE_KEY = "ai_vault_ext_scan_v1";
export const AI_VAULT_PITFALL_COOLDOWN_KEY = "ai_vault_pitfall_cooldown_v1";
