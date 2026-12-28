// Unit & integration tests for 401 + 403 (cross-day DHCP IP drift) silent re-inherit self-healing
// and strict RBAC member-403 loop prevention.
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  isDeviceIpMismatch403,
  isReinheritableAuthError,
  resetSilentReinheritStateForTest,
  trySilentReinheritOn401,
} from "../src/lib/local-pairing.js";
import {
  inspectDomain,
  postAiBusChat,
  resetAiBusEndpointCache,
  RouterError,
  setDomainExit,
  streamAiChat,
} from "../src/lib/router-api.js";

function createMockChrome({ initialPairing = null, instanceId = "inst-dhcp-test" } = {}) {
  const localMap = new Map();
  if (initialPairing) localMap.set("pairing", initialPairing);
  if (instanceId) localMap.set("instance_id", instanceId);
  const sessionMap = new Map();

  const makeArea = (map) => ({
    async get(key) {
      if (key === null || key === undefined) return Object.fromEntries(map.entries());
      if (typeof key === "string") return { [key]: map.get(key) };
      if (Array.isArray(key)) {
        const out = {};
        for (const k of key) out[k] = map.get(k);
        return out;
      }
      return Object.fromEntries(map.entries());
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj || {})) {
        map.set(k, v);
      }
    },
    async remove(keys) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) map.delete(k);
    },
  });

  return {
    localMap,
    sessionMap,
    chromeObj: {
      runtime: {
        getManifest: () => ({ version: "4.5.5" }),
      },
      storage: {
        local: makeArea(localMap),
        session: makeArea(sessionMap),
      },
    },
  };
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

test("isDeviceIpMismatch403 and isReinheritableAuthError strictly distinguish DHCP IP drift from member RBAC 403", () => {
  // 401 is always reinheritable
  const err401 = new RouterError({ error: "浏览器助手令牌无效或已被吊销，请在管理页重新配对" }, 401);
  assert.equal(isReinheritableAuthError(err401), true);
  assert.equal(isDeviceIpMismatch403(err401), false);

  // Exact router 403 message when LAN device DHCP IP changed across days
  const errIpDriftMsg = new RouterError(
    { error: "该令牌绑定的是另一台局域网设备，请在当前设备上重新配对" },
    403,
  );
  assert.equal(isDeviceIpMismatch403(errIpDriftMsg), true);
  assert.equal(isReinheritableAuthError(errIpDriftMsg), true);

  // Structured code fallback
  const errIpDriftCode = new RouterError({ error: "Forbidden", code: "device_ip_mismatch" }, 403);
  assert.equal(isDeviceIpMismatch403(errIpDriftCode), true);
  assert.equal(isReinheritableAuthError(errIpDriftCode), true);

  // RBAC member write denied MUST NEVER be treated as reinheritable
  const errMemberWrite = new RouterError(
    { error: "当前为普通成员授权，仅管理员可执行此修改" },
    403,
  );
  assert.equal(isDeviceIpMismatch403(errMemberWrite), false);
  assert.equal(isReinheritableAuthError(errMemberWrite), false);

  const errAdminPlugin = new RouterError(
    { error: "仅管理员配对令牌可执行路由器插件安装" },
    403,
  );
  assert.equal(isDeviceIpMismatch403(errAdminPlugin), false);
  assert.equal(isReinheritableAuthError(errAdminPlugin), false);

  const errNeedAdminSession = new RouterError({ error: "需要管理员会话" }, 403);
  assert.equal(isDeviceIpMismatch403(errNeedAdminSession), false);
  assert.equal(isReinheritableAuthError(errNeedAdminSession), false);

  // Unrelated 403s (origin / non-LAN / generic) MUST NOT trigger re-inherit
  const errNonLan = new RouterError({ error: "浏览器助手接口仅允许局域网设备直接访问" }, 403);
  assert.equal(isDeviceIpMismatch403(errNonLan), false);
  assert.equal(isReinheritableAuthError(errNonLan), false);

  const errGeneric403 = new RouterError({ error: "Forbidden" }, 403);
  assert.equal(isDeviceIpMismatch403(errGeneric403), false);
  assert.equal(isReinheritableAuthError(errGeneric403), false);
});

test("Case 1: HTTP 401 triggers silent re-inherit from 127.0.0.1:18618 and single retry succeeds with 200", async () => {
  resetSilentReinheritStateForTest();
  const origChrome = globalThis.chrome;
  const origFetch = globalThis.fetch;

  const mock = createMockChrome({
    initialPairing: {
      routerOrigin: "http://192.168.123.1",
      token: "old-revoked-tok",
      role: "admin",
    },
  });
  globalThis.chrome = mock.chromeObj;

  const routerTokensSeen = [];
  let helperInheritCalls = 0;

  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    if (u === "http://127.0.0.1:18618/api/local/status") {
      return jsonResponse({
        ok: true,
        paired: true,
        router_origin: "http://192.168.123.1",
        supports_inherit_pairing: true,
      });
    }
    if (u === "http://127.0.0.1:18618/api/local/pairing/inherit-ext") {
      helperInheritCalls += 1;
      return jsonResponse({
        ok: true,
        router_origin: "http://192.168.123.1",
        token: "fresh-healed-401-tok",
        role: "admin",
        client_name: "Chrome · HEAL",
      });
    }
    if (u.startsWith("http://192.168.123.1/api/ext/route-inspect")) {
      const tok = init.headers && init.headers["X-Ext-Token"];
      routerTokensSeen.push(tok);
      if (tok === "old-revoked-tok") {
        return jsonResponse(
          { ok: false, error: "浏览器助手令牌无效或已被吊销，请在管理页重新配对" },
          401,
        );
      }
      if (tok === "fresh-healed-401-tok") {
        return jsonResponse({ ok: true, domain: "app.example.org", decision: "proxy" }, 200);
      }
    }
    throw new Error("Unexpected fetch URL: " + u);
  };

  try {
    const res = await inspectDomain("app.example.org");
    assert.equal(res.ok, true);
    assert.equal(res.domain, "app.example.org");
    assert.equal(helperInheritCalls, 1);
    assert.deepEqual(routerTokensSeen, ["old-revoked-tok", "fresh-healed-401-tok"]);
    assert.equal(mock.localMap.get("pairing").token, "fresh-healed-401-tok");
  } finally {
    globalThis.fetch = origFetch;
    globalThis.chrome = origChrome;
    resetSilentReinheritStateForTest();
  }
});

test("Case 2: HTTP 403 (cross-day Wi-Fi DHCP device IP mismatch) triggers silent re-inherit and retries 200 across REST & AI chat", async () => {
  resetSilentReinheritStateForTest();
  resetAiBusEndpointCache();
  const origChrome = globalThis.chrome;
  const origFetch = globalThis.fetch;

  const mock = createMockChrome({
    initialPairing: {
      routerOrigin: "http://192.168.123.1",
      token: "stale-dhcp-ip-tok",
      role: "admin",
      deviceIp: "192.168.123.101",
    },
  });
  globalThis.chrome = mock.chromeObj;

  const routerCalls = [];
  let helperInheritCalls = 0;

  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    if (u === "http://127.0.0.1:18618/api/local/status") {
      return jsonResponse({
        ok: true,
        paired: true,
        router_origin: "http://192.168.123.1",
        supports_inherit_pairing: true,
      });
    }
    if (u === "http://127.0.0.1:18618/api/local/pairing/inherit-ext") {
      helperInheritCalls += 1;
      return jsonResponse({
        ok: true,
        router_origin: "http://192.168.123.1",
        token: "rebound-dhcp-ip-tok",
        role: "admin",
        device_ip: "192.168.123.188",
        client_name: "Chrome · DHCP",
      });
    }
    if (u.startsWith("http://192.168.123.1/")) {
      const tok = init.headers && init.headers["X-Ext-Token"];
      routerCalls.push({ url: u, token: tok });
      if (tok === "stale-dhcp-ip-tok") {
        return jsonResponse(
          { ok: false, error: "该令牌绑定的是另一台局域网设备，请在当前设备上重新配对" },
          403,
        );
      }
      if (tok === "rebound-dhcp-ip-tok") {
        if (u.includes("/api/ext/route-inspect")) {
          return jsonResponse({ ok: true, domain: "api.example.com", decision: "proxy" }, 200);
        }
        if (u.includes("/api/ext/ai-chat")) {
          return jsonResponse({ ok: true, reply: "网络诊断正常" }, 200);
        }
        if (u.includes("/api/ai-bus/chat")) {
          return jsonResponse({ ok: true, reply: "总线对话正常", model: "cairn-fast" }, 200);
        }
      }
    }
    throw new Error("Unexpected fetch URL: " + u);
  };

  try {
    // 2a. Standard call() path heals on 403 IP mismatch and retries 200
    const inspectRes = await inspectDomain("api.example.com");
    assert.equal(inspectRes.ok, true);
    assert.equal(helperInheritCalls, 1);
    assert.equal(routerCalls.length, 2);
    assert.equal(routerCalls[0].token, "stale-dhcp-ip-tok");
    assert.equal(routerCalls[1].token, "rebound-dhcp-ip-tok");
    assert.equal(mock.localMap.get("pairing").deviceIp, "192.168.123.188");

    // 2b. streamAiChat() also heals on 403 IP mismatch when cooldown is cleared
    resetSilentReinheritStateForTest();
    mock.sessionMap.clear();
    mock.localMap.set("pairing", {
      routerOrigin: "http://192.168.123.1",
      token: "stale-dhcp-ip-tok",
      role: "admin",
    });
    const chatRes = await streamAiChat({ message: "检查当前线路" });
    assert.equal(chatRes.ok, true);
    assert.equal(chatRes.reply, "网络诊断正常");
    assert.equal(helperInheritCalls, 2);

    // 2c. postAiBusChat() (stored pairing) also heals on 403 IP mismatch
    resetSilentReinheritStateForTest();
    mock.sessionMap.clear();
    mock.localMap.set("pairing", {
      routerOrigin: "http://192.168.123.1",
      token: "stale-dhcp-ip-tok",
      role: "admin",
    });
    const busRes = await postAiBusChat({ message: "摘要", model: "cairn-fast" });
    assert.equal(busRes.ok, true);
    assert.equal(busRes.reply, "总线对话正常");
    assert.equal(helperInheritCalls, 3);
  } finally {
    globalThis.fetch = origFetch;
    globalThis.chrome = origChrome;
    resetSilentReinheritStateForTest();
    resetAiBusEndpointCache();
  }
});

test("Case 3: HTTP 403 from member RBAC denial or persistent 403 after re-inherit NEVER loops", async () => {
  resetSilentReinheritStateForTest();
  const origChrome = globalThis.chrome;
  const origFetch = globalThis.fetch;

  const mock = createMockChrome({
    initialPairing: {
      routerOrigin: "http://192.168.123.1",
      token: "member-valid-tok",
      role: "member",
    },
  });
  globalThis.chrome = mock.chromeObj;

  let helperHits = 0;
  let routerWriteHits = 0;
  let routerPersistent403Hits = 0;

  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("http://127.0.0.1:18618/")) {
      helperHits += 1;
      if (u.endsWith("/api/local/status")) {
        return jsonResponse({
          ok: true,
          paired: true,
          router_origin: "http://192.168.123.1",
          supports_inherit_pairing: true,
        });
      }
      return jsonResponse({
        ok: true,
        router_origin: "http://192.168.123.1",
        token: `healed-tok-${helperHits}`,
        role: "member",
      });
    }
    if (u.endsWith("/api/ext/domain-slot-rule")) {
      routerWriteHits += 1;
      return jsonResponse(
        { ok: false, error: "当前为普通成员授权，仅管理员可执行此修改" },
        403,
      );
    }
    if (u.includes("/api/ext/route-inspect")) {
      routerPersistent403Hits += 1;
      return jsonResponse(
        { ok: false, error: "该令牌绑定的是另一台局域网设备，请在当前设备上重新配对" },
        403,
      );
    }
    throw new Error("Unexpected URL: " + u + " method=" + (init.method || "GET"));
  };

  try {
    // 3a. Member RBAC 403 MUST NOT touch local helper and MUST NOT retry
    await assert.rejects(
      () => setDomainExit("example.com", "slot-us", "device"),
      (err) => err instanceof RouterError && err.status === 403 && /普通成员/.test(err.message),
    );
    assert.equal(routerWriteHits, 1, "member write 403 must not retry router");
    assert.equal(helperHits, 0, "member write 403 must never probe or re-inherit from 127.0.0.1:18618");
    assert.equal(mock.localMap.get("pairing").token, "member-valid-tok");

    // Direct call to trySilentReinheritOn401 with member 403 error also exits immediately
    const directRes = await trySilentReinheritOn401({
      failedToken: "member-valid-tok",
      failedOrigin: "http://192.168.123.1",
      error: new RouterError({ error: "当前为普通成员授权，仅管理员可执行此修改" }, 403),
      storage: mock.chromeObj.storage.session,
    });
    assert.equal(directRes.ok, false);
    assert.equal(directRes.reason, "non_reinheritable");
    assert.equal(helperHits, 0);

    // 3b. Persistent 403 IP mismatch even after minting a new token retries AT MOST ONCE, then cooldown blocks follow-up loops
    await assert.rejects(
      () => inspectDomain("app.example.org"),
      (err) => err instanceof RouterError && err.status === 403 && /另一台局域网设备/.test(err.message),
    );
    assert.equal(routerPersistent403Hits, 2, "must try initial request + at most 1 retry, never recursion");
    assert.equal(helperHits, 2, "1 status probe + 1 inherit-ext POST");

    // Immediate second call hits 30s cooldown so helper is NOT called again and router is hit only once
    await assert.rejects(
      () => inspectDomain("app.example.org"),
      (err) => err instanceof RouterError && err.status === 403,
    );
    assert.equal(helperHits, 2, "cooldown must block further loopback inherit attempts");
    assert.equal(routerPersistent403Hits, 3);
  } finally {
    globalThis.fetch = origFetch;
    globalThis.chrome = origChrome;
    resetSilentReinheritStateForTest();
  }
});
