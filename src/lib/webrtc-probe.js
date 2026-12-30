// Single Source of Truth for zero-STUN local-only WebRTC candidate probing (ADR-012 / ADR-016).
// Security invariants:
//   1. Strictly iceServers: [] — NEVER contacts any external STUN/TURN server or probes public IP.
//   2. Hard timeout cap (default 150ms) with deterministic RTCPeerConnection cleanup.

export function isPlaintextWebRTCIp(addr) {
  const a = String(addr || "").trim().toLowerCase();
  if (!a || a.endsWith(".local")) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(a)) {
    return a !== "0.0.0.0" && !a.startsWith("127.");
  }
  if (a.includes(":")) {
    return a !== "::" && a !== "::1";
  }
  return false;
}

export function inspectWebRTCCandidateLine(rawLine) {
  const line = typeof rawLine === "string" ? rawLine : String((rawLine && rawLine.candidate) || "");
  if (!line) return false;
  const parts = line.trim().split(/\s+/);
  if (parts.length >= 5 && (parts[0].startsWith("candidate:") || parts[0].startsWith("a=candidate:"))) {
    if (isPlaintextWebRTCIp(parts[4])) return true;
  }
  const raddrIdx = parts.indexOf("raddr");
  if (raddrIdx > 0 && parts[raddrIdx + 1] && isPlaintextWebRTCIp(parts[raddrIdx + 1])) {
    return true;
  }
  return false;
}

// classifyWebRTCCandidates evaluates local-only ICE candidates (iceServers: []) with zero STUN traffic.
export function classifyWebRTCCandidates(candidates = [], { supported = true, error = false } = {}) {
  if (!supported || error) {
    return { status: "disabled", label: "WebRTC 已禁用", tone: "ok", leaked: false };
  }
  const list = Array.isArray(candidates) ? candidates : [];
  for (const raw of list) {
    if (inspectWebRTCCandidateLine(raw)) {
      return { status: "leaked", label: "WebRTC 暴露本地 IP", tone: "warn", leaked: true };
    }
  }
  return { status: "protected", label: "WebRTC 已防护", tone: "ok", leaked: false };
}

export function isExemptExtensionWebRTCContext(protocol) {
  const p = String(protocol || "").trim().toLowerCase();
  if (!p) return false;
  return (
    p === "chrome-extension:" ||
    p === "moz-extension:" ||
    p === "extension:" ||
    p === "chrome:" ||
    p === "edge:" ||
    p === "devtools:" ||
    p === "about:"
  );
}

// runLocalWebRTCProbe runs a zero-STUN local ICE candidate check ONLY in regular web-page / test
// contexts. Chromium intentionally exempts chrome-extension:// pages from webRTCIPHandlingPolicy
// and mDNS obfuscation, so probing inside an extension popup/sidepanel always leaks host NIC IPs
// even when WebRTC is 100% locked down for web pages. Refuse to emit false leak evidence there.
export function runLocalWebRTCProbe({
  timeoutMs = 150,
  RTCPeerConnectionCtor = typeof globalThis !== "undefined"
    ? globalThis.RTCPeerConnection || globalThis.webkitRTCPeerConnection
    : null,
  locationProtocol = typeof globalThis !== "undefined" && globalThis.location
    ? globalThis.location.protocol
    : "",
} = {}) {
  if (isExemptExtensionWebRTCContext(locationProtocol)) {
    return Promise.resolve({
      status: "exempt",
      label: "扩展页豁免检测",
      tone: "muted",
      leaked: false,
      exempt: true,
      context: "extension_exempt",
    });
  }
  return new Promise((resolve) => {
    if (typeof RTCPeerConnectionCtor !== "function") {
      resolve(classifyWebRTCCandidates([], { supported: false }));
      return;
    }
    let pc = null;
    let settled = false;
    const candidates = [];
    let timer = null;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (pc) {
        try {
          pc.onicecandidate = null;
          pc.close();
        } catch {
          /* ignore */
        }
        pc = null;
      }
      resolve(res);
    };
    const capMs = Math.max(20, Math.min(1000, Number(timeoutMs) || 150));
    timer = setTimeout(() => {
      finish(classifyWebRTCCandidates(candidates, { supported: true }));
    }, capMs);
    try {
      pc = new RTCPeerConnectionCtor({ iceServers: [] });
      pc.createDataChannel("cairn-probe");
      pc.onicecandidate = (ev) => {
        if (!ev || !ev.candidate) {
          finish(classifyWebRTCCandidates(candidates, { supported: true }));
          return;
        }
        const cand = ev.candidate.candidate || "";
        if (cand) {
          candidates.push(cand);
          const check = classifyWebRTCCandidates(candidates, { supported: true });
          if (check.leaked) {
            finish(check);
          }
        }
      };
      pc.createOffer()
        .then((offer) => (pc ? pc.setLocalDescription(offer) : null))
        .catch(() => {
          finish(classifyWebRTCCandidates([], { supported: false, error: true }));
        });
    } catch {
      finish(classifyWebRTCCandidates([], { supported: false, error: true }));
    }
  });
}

// Self-contained zero-closure version for MV3 chrome.scripting.executeScript({ func: runLocalWebRTCProbeInPage }).
// Strictly iceServers: [] (zero external STUN / zero public IP probes).
export function runLocalWebRTCProbeInPage(timeoutMs = 150) {
  return new Promise((resolve) => {
    const proto = typeof window !== "undefined" && window.location ? String(window.location.protocol || "").toLowerCase() : "";
    if (proto && proto !== "http:" && proto !== "https:") {
      resolve({
        status: "exempt",
        label: "扩展页豁免检测",
        title: "浏览器对扩展内部页面豁免 WebRTC 策略，不作为网页泄露依据",
        tone: "muted",
        leaked: false,
        exempt: true,
        context: "extension_exempt",
      });
      return;
    }
    const RTCPeer =
      typeof window !== "undefined" && (window.RTCPeerConnection || window.webkitRTCPeerConnection);
    if (typeof RTCPeer !== "function") {
      resolve({ status: "disabled", label: "WebRTC 已禁用", title: "WebRTC 已禁用，未暴露本地 IP", tone: "ok", leaked: false, context: "webpage" });
      return;
    }
    let pc = null;
    let settled = false;
    let leaked = false;
    let timer = null;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (pc) {
        try {
          pc.onicecandidate = null;
          pc.close();
        } catch {
          /* ignore */
        }
        pc = null;
      }
      resolve(res);
    };
    const isPlainIp = (addr) => {
      const a = String(addr || "").trim().toLowerCase();
      if (!a || a.endsWith(".local")) return false;
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(a)) {
        return a !== "0.0.0.0" && !a.startsWith("127.");
      }
      if (a.includes(":")) {
        return a !== "::" && a !== "::1";
      }
      return false;
    };
    const checkLine = (line) => {
      const parts = String(line || "").trim().split(/\s+/);
      if (parts.length >= 5 && (parts[0].startsWith("candidate:") || parts[0].startsWith("a=candidate:"))) {
        if (isPlainIp(parts[4])) return true;
      }
      const raddrIdx = parts.indexOf("raddr");
      if (raddrIdx > 0 && parts[raddrIdx + 1] && isPlainIp(parts[raddrIdx + 1])) return true;
      return false;
    };
    const makeRes = (didLeak) =>
      didLeak
        ? { status: "leaked", label: "WebRTC 暴露本地 IP", title: "WebRTC 暴露本地 IP，存在本地地址泄露风险", tone: "warn", leaked: true, context: "webpage" }
        : { status: "protected", label: "WebRTC 已防护", title: "WebRTC 未暴露本地 IP", tone: "ok", leaked: false, context: "webpage" };

    const capMs = Math.max(20, Math.min(1000, Number(timeoutMs) || 150));
    timer = setTimeout(() => finish(makeRes(leaked)), capMs);
    try {
      pc = new RTCPeer({ iceServers: [] });
      pc.createDataChannel("cairn-probe");
      pc.onicecandidate = (ev) => {
        if (ev && ev.candidate && ev.candidate.candidate) {
          if (checkLine(ev.candidate.candidate)) {
            leaked = true;
            finish(makeRes(true));
          }
        } else if (ev && ev.candidate === null) {
          finish(makeRes(leaked));
        }
      };
      pc.createOffer()
        .then((offer) => (pc ? pc.setLocalDescription(offer) : null))
        .catch(() =>
          finish({ status: "disabled", label: "WebRTC 已禁用", title: "WebRTC 已禁用，未暴露本地 IP", tone: "ok", leaked: false }),
        );
    } catch {
      finish({ status: "disabled", label: "WebRTC 已禁用", title: "WebRTC 已禁用，未暴露本地 IP", tone: "ok", leaked: false });
    }
  });
}
