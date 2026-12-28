// Single Source of Truth for all chrome.storage.local and chrome.storage.session keys (ADR-008 / ADR-076).
// Every module across background, popup, sidepanel, options, and lib MUST import keys from here
// rather than duplicating string literals.

// Pairing & auth (chrome.storage.local / chrome.storage.session)
export const PAIRING_STORAGE_KEY = "pairing";
export const LAST_ROUTER_ORIGIN_KEY = "lastRouterOrigin";
export const INSTANCE_ID_KEY = "instance_id";
export const PENDING_PAIR_KEY = "pending_pair_v1";
export const PENDING_PAIR_NOTICE_KEY = "pending_pair_notice";
export const REINHERIT_401_COOLDOWN_KEY = "pairing:reinherit_401_last_at";

// Notifications, sidepanel handoff & per-tab session caches
export const NOTIF_STORAGE_KEY = "notifications:latest";
export const NOTIF_PREF_KEY = "notifPrefs:v1";
export const SIDEPANEL_ACTION_KEY = "sidepanel:pending_action";
export const SLOW_TAB_PREFIX = "slow:";
export const INSPECT_CACHE_PREFIX = "inspect:";
export const CONSISTENCY_CACHE_PREFIX = "consistency:";

// Router capability handshake & AI DLP policy
export const HANDSHAKE_CACHE_KEY = "router:handshake";
export const DLP_POLICY_KEY = "ai_dlp_policy_v1";
export const DLP_POLICY_STORAGE_KEY = DLP_POLICY_KEY;

// Preferences & feature state
export const AI_MODEL_PREFS_KEY = "aiModelPrefs";
export const THEME_PREF_KEY = "cairn_theme_v1";
export const BRANDING_CACHE_KEY = "cairn_branding_v1";
export const BRANDING_PROBE_MISS_KEY = "cairn_branding_probe_miss_v1";
export const FEATURE_HUB_STORAGE_KEY = "cairn:feature_hub:v1";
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

// Unified Web Monitor
export const MONITOR_AUTH_ALERTS_KEY = "monitor:auth_alerts";
export const MONITOR_TABS_KEY = "monitor:active_tabs";

// Resident mode & Open API
export const RESIDENT_SETTINGS_KEY = "resident:v1";
export const RESIDENT_LAST_KEY = "resident:last";
export const RESIDENT_TABS_KEY = "resident:tabs";
export const OPEN_API_SETTINGS_KEY = "openapi:v1";
export const OPEN_API_LOG_KEY = "openapi:log";
export const OPEN_API_TABS_KEY = "openapi:tabs";
export const OPEN_API_ALIVE_KEY = "openapi:alive";
