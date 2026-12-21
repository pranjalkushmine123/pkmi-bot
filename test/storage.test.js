"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { Store } = require("../index");

function temporaryStore(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "pkmi-test-"));
  const store = new Store(path.join(directory, "test.sqlite3"));
  t.after(() => {
    store.db.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });
  return store;
}

test("whitelist scopes user and role entries by server", (t) => {
  const store = temporaryStore(t);
  store.whitelistSet("guild-a", "user", "user-a", true);
  store.whitelistSet("guild-a", "role", "role-a", true);

  assert.equal(store.whitelistHas("guild-a", "user-a"), true);
  assert.equal(store.whitelistHas("guild-a", "other-user", ["role-a"]), true);
  assert.equal(store.whitelistHas("guild-b", "other-user", ["role-a"]), false);
  store.whitelistSet("guild-a", "role", "role-a", false);
  assert.equal(store.whitelistHas("guild-a", "other-user", ["role-a"]), false);
});

test("spam strike escalation is independent and expires after 30 days", (t) => {
  const store = temporaryStore(t);
  assert.equal(store.recordSpam("guild-a", "user-a"), 1);
  assert.equal(store.recordSpam("guild-a", "user-a"), 2);
  store.addWarning("guild-a", "user-a", "moderator", "manual warning");
  assert.equal(store.recordSpam("guild-a", "user-a"), 3);

  store.db.prepare("UPDATE spam_violations SET updated_at=? WHERE guild_id=? AND user_id=?")
    .run(Math.floor(Date.now() / 1000) - 31 * 86400, "guild-a", "user-a");
  assert.equal(store.recordSpam("guild-a", "user-a"), 1);
  assert.equal(store.warnings("guild-a", "user-a").length, 1);
});

test("lockdown records preserve explicit allow, deny, and neutral channel states", (t) => {
  const store = temporaryStore(t);
  store.rememberLock("guild-a", "channel-allow", true);
  store.rememberLock("guild-a", "channel-deny", false);
  store.rememberLock("guild-a", "channel-neutral", null);

  assert.deepEqual(
    store.lockedChannels("guild-a").map((row) => [row.channel_id, row.send_messages]),
    [
      ["channel-allow", 1],
      ["channel-deny", 0],
      ["channel-neutral", null],
    ],
  );
  store.forgetLock("guild-a", "channel-allow");
  assert.equal(store.lockedChannels("guild-a").length, 2);
});

test("AFK status is isolated per server and can be cleared", (t) => {
  const store = temporaryStore(t);
  store.setAfk("guild-a", "user-a", "taking a break");
  assert.equal(store.getAfk("guild-a", "user-a").reason, "taking a break");
  assert.equal(store.getAfk("guild-b", "user-a"), undefined);
  store.clearAfk("guild-a", "user-a");
  assert.equal(store.getAfk("guild-a", "user-a"), undefined);
});
