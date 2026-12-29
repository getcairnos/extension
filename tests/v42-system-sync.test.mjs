// Unit & security guard tests for AI Browser Assistant local-pairing & roaming resilience.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  executeInheritPairing,
  LOCAL_DESKTOP_HELPER_ORIGIN,
  normalizeSafeLocalRouterOrigin,
  probeLocalDesktopPairing,
} from "../src/lib/local-pairing.js";
import { shouldPreservePairingOnError } from "../src/lib/router-api.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));

function mockJsonResp(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async json() {
      return body;
    },
  };
}

test("Follow-me AI Guard roaming preserves stored X-Ext-Token on transient network switches", () => {
  assert.equal(shouldPreservePairingOnError({ status: 0 }), true);
  assert.equal(shouldPreservePairingOnError({ status: 502 }), true);
  assert.equal(shouldPreservePairingOnError({ status: 401 }), false);
  assert.equal(shouldPreservePairingOnError({ status: 403 }), false);
});

test("local desktop helper probe & one-click code-free inherit pairing mints independent X-Ext-Token", async () => {
  assert.equal(LOCAL_DESKTOP_HELPER_ORIGIN, "http://127.0.0.1:18618");

  const probeOk = await probeLocalDesktopPairing({
    fetchImpl: async (url) => {
      assert.equal(url, "http://127.0.0.1:18618/api/local/status");
      return mockJsonResp({
        ok: true,
        paired: true,
        router_origin: "http://192.168.123.1",
        version: "1.6.0",
      });
    },
  });
  assert.equal(probeOk.available, true);
  assert.equal(probeOk.paired, true);
  assert.equal(probeOk.routerOrigin, "http://192.168.123.1");

  const probeOff = await probeLocalDesktopPairing({
    fetchImpl: async () => {
      throw new Error("ECONNREFUSED");
    },
  });
  assert.equal(probeOff.available, false);

  let savedPairing = null;
  let routerCalledOrigin = "";
  const pairRes = await executeInheritPairing(
    { routerOrigin: "http://192.168.123.1", clientName: "Chrome 办公" },
    {
      getInstanceIdFn: async () => "inst-uuid-1",
      fetchImpl: async (url) => {
        assert.equal(url, "http://127.0.0.1:18618/api/local/pairing/inherit-ext");
        return mockJsonResp({
          ok: true,
          router_origin: "http://192.168.123.1",
          inherit_token: "inh-ticket-xyz",
        });
      },
      inheritViaRouterFn: async (origin, opts) => {
        routerCalledOrigin = origin;
        assert.equal(opts.inheritToken, "inh-ticket-xyz");
        return { ok: true, token: "fresh-ext-token-999", client_name: "Chrome 办公", role: "admin" };
      },
      savePairingFn: async (p) => {
        savedPairing = p;
      },
    },
  );
  assert.equal(routerCalledOrigin, "http://192.168.123.1");
  assert.equal(pairRes.ok, true);
  assert.equal(savedPairing.token, "fresh-ext-token-999");
  assert.equal(savedPairing.name, "Chrome 办公");
  assert.equal(savedPairing.pairedVia, "desktop_inherit");

  // Security regression: reject public domains, public IPs, javascript:, credentialed URLs; allow router.cairnos.net & LAN IPs
  assert.equal(normalizeSafeLocalRouterOrigin("https://evil.example.com"), "");
  assert.equal(normalizeSafeLocalRouterOrigin("http://8.8.8.8"), "");
  assert.equal(normalizeSafeLocalRouterOrigin("javascript:alert(1)"), "");
  assert.equal(normalizeSafeLocalRouterOrigin("http://user:pass@192.168.123.1"), "");
  assert.equal(normalizeSafeLocalRouterOrigin("http://192.168.123.1:8080"), "http://192.168.123.1:8080");
  assert.equal(normalizeSafeLocalRouterOrigin("http://router.cairnos.net"), "http://router.cairnos.net");

  const maliciousProbe = await probeLocalDesktopPairing({
    fetchImpl: async () => mockJsonResp({ ok: true, paired: true, router_origin: "https://evil.example.com" }),
  });
  assert.equal(maliciousProbe.paired, false);
  assert.equal(maliciousProbe.routerOrigin, "");
});

test("executeInheritPairing reads router label field and sends browser_instance_id", async () => {
  let sentHelperBody = null;
  const pairOut = await executeInheritPairing(
    { routerOrigin: "http://192.168.123.1", persist: false },
    {
      getInstanceIdFn: async () => "inst-abc",
      fetchImpl: async (_url, init) => {
        sentHelperBody = JSON.parse(init.body);
        return mockJsonResp({
          ok: true,
          router_origin: "http://192.168.123.1",
          token: "ext-tok-minted",
          label: "WorkPC · AI浏览器助手（同机互信）",
          role: "admin",
        });
      },
    },
  );
  assert.equal(sentHelperBody.browser_instance_id, "inst-abc");
  assert.equal(pairOut.pairing.name, "WorkPC · AI浏览器助手（同机互信）");

  const code = readFileSync(join(ROOT, "src/lib/local-pairing.js"), "utf8");
  assert.doesNotMatch(code, /\beval\s*\(|new\s+Function\s*\(/, "local-pairing.js must remain 100% MV3 pure-white");
});
