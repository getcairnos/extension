// Persistent code-free pairing state & single-step poller.
// Lives in chrome.storage.local so closing the popup when switching to the router WebUI
// never interrupts approval polling; background.js drives the poll via interval + chrome.alarms.

import { defaultClientName, normalizePairingRole } from "./router-api.js";
import { PENDING_PAIR_KEY, PENDING_PAIR_NOTICE_KEY } from "./storage-keys.js";

export { PENDING_PAIR_KEY, PENDING_PAIR_NOTICE_KEY };
export const PENDING_PAIR_ALARM = "cairn-pending-pair-poll";
export const PENDING_PAIR_POLL_MS = 2000;
export const PENDING_PAIR_ALARM_MINUTES = 0.5;
export const PENDING_PAIR_DEFAULT_TTL_SEC = 300;

export function isPendingPairActive(pending, nowMs = Date.now()) {
  if (!pending || typeof pending !== "object") return false;
  if (!pending.routerOrigin || !pending.requestId) return false;
  if (pending.expiresAt && nowMs >= Number(pending.expiresAt)) return false;
  return true;
}

export async function loadPendingPair(storage = chrome.storage.local) {
  const got = await storage.get(PENDING_PAIR_KEY);
  const item = got && got[PENDING_PAIR_KEY];
  if (!item || typeof item !== "object" || !item.routerOrigin || !item.requestId) return null;
  return item;
}

export async function savePendingPair(pending, storage = chrome.storage.local) {
  await storage.set({ [PENDING_PAIR_KEY]: pending });
}

export async function clearPendingPair(storage = chrome.storage.local) {
  await storage.remove(PENDING_PAIR_KEY);
}

// pollPendingPairOnce executes one background check of pending_pair_v1.
// Transient network errors keep pending_pair_v1 alive so polling resumes on the next tick/alarm.
export async function pollPendingPairOnce({
  loadPending,
  clearPending,
  pollStatus,
  savePairing,
  getInstanceId,
  now = () => Date.now(),
}) {
  const pending = await loadPending();
  if (!pending || !pending.routerOrigin || !pending.requestId) {
    return { state: "idle" };
  }
  if (pending.expiresAt && now() >= Number(pending.expiresAt)) {
    await clearPending();
    return {
      state: "expired",
      error: "授权申请已过期，请重新点击“自动探测并申请授权”",
    };
  }

  let st;
  try {
    st = await pollStatus(pending.routerOrigin, pending.requestId);
  } catch (err) {
    if (err && Number(err.status) === 403) {
      await clearPending();
      return {
        state: "error",
        error: (err && err.message) || "该配对请求属于另一台局域网设备",
      };
    }
    return {
      state: "retry",
      pending,
      error: (err && err.message) || "",
    };
  }

  if (st && st.status === "approved" && st.token) {
    const instId = getInstanceId ? await getInstanceId().catch(() => "") : "";
    const pairing = {
      routerOrigin: pending.routerOrigin,
      token: st.token,
      pairingId: st.pairing_id,
      deviceIp: st.device_ip,
      name: st.name || pending.deviceName || defaultClientName(instId),
      role: normalizePairingRole(st.role),
    };
    await savePairing(pairing);
    await clearPending();
    return { state: "approved", pairing };
  }
  if (st && st.status === "rejected") {
    await clearPending();
    return {
      state: "rejected",
      error: "路由器管理员已拒绝本次授权申请",
    };
  }
  if (st && st.status === "expired") {
    await clearPending();
    return {
      state: "expired",
      error: "授权申请已过期，请重新点击“自动探测并申请授权”",
    };
  }
  return { state: "pending", pending };
}
