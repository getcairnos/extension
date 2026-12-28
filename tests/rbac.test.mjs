import test from "node:test";
import assert from "node:assert/strict";

import {
  buildContextMenuSpecs,
  MENU_COPY_DIAG,
  MENU_DIAGNOSE_PAGE,
  MENU_LOCK_RESIDENTIAL,
  MENU_OPEN_SIDEPANEL,
  MENU_ROUTE_DETAILS,
} from "../src/lib/context-menu.js";
import { formatLockBarState, shouldShowManualSwitch } from "../src/lib/popup-view.js";
import { formatRoleLabel, isMemberRole, normalizePairingRole } from "../src/lib/router-api.js";

test("role normalization and display labels", () => {
  assert.equal(normalizePairingRole("member"), "member");
  assert.equal(normalizePairingRole(" MEMBER "), "member");
  assert.equal(normalizePairingRole("admin"), "admin");
  assert.equal(normalizePairingRole(""), "admin");
  assert.equal(normalizePairingRole(undefined), "admin");

  assert.equal(isMemberRole("member"), true);
  assert.equal(isMemberRole({ role: "member" }), true);
  assert.equal(isMemberRole({ role: "admin" }), false);
  assert.equal(isMemberRole({}), false);

  assert.equal(formatRoleLabel("member"), "普通成员");
  assert.equal(formatRoleLabel("admin"), "管理员");
  assert.equal(formatRoleLabel(""), "管理员");
});

test("popup manual switch is hidden for member role", () => {
  assert.equal(
    shouldShowManualSwitch({ managed: true, viewMode: "overseas", isHighRisk: false, isLocked: false, role: "admin" }),
    true,
  );
  assert.equal(
    shouldShowManualSwitch({ managed: true, viewMode: "overseas", isHighRisk: false, isLocked: false, role: "member" }),
    false,
  );
});

test("popup lock bar hides write controls for member while showing read-only locked indicator", () => {
  const memberUnlocked = formatLockBarState({
    viewMode: "overseas",
    managed: true,
    host: "app.example.org",
    isLocked: false,
    role: "member",
  });
  assert.equal(memberUnlocked.visible, false);
  assert.equal(memberUnlocked.readOnly, true);

  const memberLocked = formatLockBarState({
    viewMode: "overseas",
    managed: true,
    host: "app.example.org",
    isLocked: true,
    role: "member",
  });
  assert.equal(memberLocked.visible, true);
  assert.equal(memberLocked.locked, true);
  assert.equal(memberLocked.readOnly, true);
  assert.equal(memberLocked.actionText, "");
  assert.match(memberLocked.text, /普通成员只读/);

  const adminUnlocked = formatLockBarState({
    viewMode: "overseas",
    managed: true,
    host: "app.example.org",
    isLocked: false,
    role: "admin",
  });
  assert.equal(adminUnlocked.visible, true);
  assert.equal(Boolean(adminUnlocked.readOnly), false);
  assert.equal(adminUnlocked.actionText, "绑定指定固定业务出口");
});

test("context menu omits MENU_LOCK_RESIDENTIAL for member role while keeping read-only items", () => {
  const adminIds = buildContextMenuSpecs({ role: "admin" }).map((s) => s.id);
  assert.ok(adminIds.includes(MENU_LOCK_RESIDENTIAL));
  assert.ok(adminIds.includes(MENU_ROUTE_DETAILS));
  assert.ok(adminIds.includes(MENU_DIAGNOSE_PAGE));
  assert.ok(adminIds.includes(MENU_COPY_DIAG));
  assert.ok(adminIds.includes(MENU_OPEN_SIDEPANEL));

  const memberIds = buildContextMenuSpecs({ role: "member" }).map((s) => s.id);
  assert.ok(!memberIds.includes(MENU_LOCK_RESIDENTIAL), "member must not see write-only lock menu item");
  assert.ok(memberIds.includes(MENU_ROUTE_DETAILS));
  assert.ok(memberIds.includes(MENU_DIAGNOSE_PAGE));
  assert.ok(memberIds.includes(MENU_COPY_DIAG));
  assert.ok(memberIds.includes(MENU_OPEN_SIDEPANEL));
});
