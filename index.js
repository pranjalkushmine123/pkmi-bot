"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");
const {
  AuditLogEvent,
  ChannelType,
  Client,
  EmbedBuilder,
  GatewayIntentBits,
  PermissionFlagsBits,
  PermissionsBitField,
  REST,
  Routes,
  SlashCommandBuilder,
} = require("discord.js");

const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, "data");
const DB_FILE = path.join(DATA_DIR, "pkmi.sqlite3");
const BRAND = 0x5865f2;
const COLORS = { success: 0x2ecc71, warning: 0xf1c40f, danger: 0xe74c3c };

function loadEnv() {
  const file = path.join(ROOT, ".env");
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, "utf8").split(/\r?\n/)) {
    const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!match || match[1] in process.env) continue;
    process.env[match[1]] = match[2].replace(/^(['"])(.*)\1$/, "$2");
  }
}

loadEnv();
const TOKEN = process.env.DISCORD_TOKEN;
const OWNER_ID = process.env.OWNER_ID || "";
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });

class Store {
  constructor(file) {
    this.db = new DatabaseSync(file);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 15000;
      CREATE TABLE IF NOT EXISTS settings (
        guild_id TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL,
        PRIMARY KEY (guild_id, name)
      );
      CREATE TABLE IF NOT EXISTS whitelist (
        guild_id TEXT NOT NULL, kind TEXT NOT NULL, target_id TEXT NOT NULL,
        PRIMARY KEY (guild_id, kind, target_id)
      );
      CREATE TABLE IF NOT EXISTS security_events (
        id INTEGER PRIMARY KEY, guild_id TEXT NOT NULL, actor_id TEXT NOT NULL,
        action TEXT NOT NULL, occurred_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_security_actor
        ON security_events (guild_id, actor_id, occurred_at);
      CREATE TABLE IF NOT EXISTS spam_violations (
        guild_id TEXT NOT NULL, user_id TEXT NOT NULL, count INTEGER NOT NULL,
        updated_at INTEGER NOT NULL, PRIMARY KEY (guild_id, user_id)
      );
      CREATE TABLE IF NOT EXISTS warnings (
        id INTEGER PRIMARY KEY, guild_id TEXT NOT NULL, user_id TEXT NOT NULL,
        moderator_id TEXT NOT NULL, reason TEXT NOT NULL, created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS lockdown_overwrites (
        guild_id TEXT NOT NULL, channel_id TEXT NOT NULL, send_messages INTEGER,
        PRIMARY KEY (guild_id, channel_id)
      );
      CREATE TABLE IF NOT EXISTS afk (
        guild_id TEXT NOT NULL, user_id TEXT NOT NULL, reason TEXT NOT NULL,
        created_at INTEGER NOT NULL, PRIMARY KEY (guild_id, user_id)
      );
    `);
  }

  get(guildId, key, fallback = null) {
    return this.db.prepare("SELECT value FROM settings WHERE guild_id=? AND name=?").get(String(guildId), key)?.value ?? fallback;
  }

  set(guildId, key, value) {
    this.db.prepare(`INSERT INTO settings (guild_id,name,value) VALUES (?,?,?)
      ON CONFLICT(guild_id,name) DO UPDATE SET value=excluded.value`)
      .run(String(guildId), key, String(value));
  }

  unset(guildId, key) {
    this.db.prepare("DELETE FROM settings WHERE guild_id=? AND name=?").run(String(guildId), key);
  }

  enabled(guildId, name) {
    return this.get(guildId, `anti_${name}`, "off") === "on";
  }

  whitelistHas(guildId, userId, roleIds = []) {
    if (this.db.prepare("SELECT 1 FROM whitelist WHERE guild_id=? AND kind='user' AND target_id=?")
      .get(String(guildId), String(userId))) return true;
    return roleIds.some((roleId) => this.db.prepare(
      "SELECT 1 FROM whitelist WHERE guild_id=? AND kind='role' AND target_id=?",
    ).get(String(guildId), String(roleId)));
  }

  whitelistSet(guildId, kind, id, enabled) {
    if (enabled) {
      this.db.prepare("INSERT OR IGNORE INTO whitelist (guild_id,kind,target_id) VALUES (?,?,?)")
        .run(String(guildId), kind, String(id));
    } else {
      this.db.prepare("DELETE FROM whitelist WHERE guild_id=? AND kind=? AND target_id=?")
        .run(String(guildId), kind, String(id));
    }
  }

  whitelistList(guildId) {
    return this.db.prepare("SELECT kind,target_id FROM whitelist WHERE guild_id=? ORDER BY kind,target_id")
      .all(String(guildId));
  }

  recordAction(guildId, actorId, action, windowSeconds) {
    const now = Math.floor(Date.now() / 1000);
    this.db.prepare("DELETE FROM security_events WHERE occurred_at < ?").run(now - 120);
    this.db.prepare("INSERT INTO security_events (guild_id,actor_id,action,occurred_at) VALUES (?,?,?,?)")
      .run(String(guildId), String(actorId), action, now);
    return this.db.prepare(`SELECT COUNT(*) AS count FROM security_events
      WHERE guild_id=? AND actor_id=? AND occurred_at>=?`)
      .get(String(guildId), String(actorId), now - windowSeconds).count;
  }

  clearActions(guildId, actorId) {
    this.db.prepare("DELETE FROM security_events WHERE guild_id=? AND actor_id=?")
      .run(String(guildId), String(actorId));
  }

  recordSpam(guildId, userId) {
    const now = Math.floor(Date.now() / 1000);
    this.db.prepare(`INSERT INTO spam_violations (guild_id,user_id,count,updated_at) VALUES (?,?,1,?)
      ON CONFLICT(guild_id,user_id) DO UPDATE SET
      count=CASE WHEN spam_violations.updated_at < ? THEN 1 ELSE spam_violations.count+1 END,
      updated_at=excluded.updated_at`)
      .run(String(guildId), String(userId), now, now - 30 * 86400);
    return this.db.prepare("SELECT count FROM spam_violations WHERE guild_id=? AND user_id=?")
      .get(String(guildId), String(userId)).count;
  }

  addWarning(guildId, userId, moderatorId, reason) {
    this.db.prepare("INSERT INTO warnings (guild_id,user_id,moderator_id,reason,created_at) VALUES (?,?,?,?,?)")
      .run(String(guildId), String(userId), String(moderatorId), reason.slice(0, 500), Math.floor(Date.now() / 1000));
    return this.db.prepare("SELECT COUNT(*) AS count FROM warnings WHERE guild_id=? AND user_id=?")
      .get(String(guildId), String(userId)).count;
  }

  warnings(guildId, userId) {
    return this.db.prepare("SELECT moderator_id,reason,created_at FROM warnings WHERE guild_id=? AND user_id=? ORDER BY id DESC LIMIT 10")
      .all(String(guildId), String(userId));
  }

  rememberLock(guildId, channelId, value) {
    this.db.prepare("INSERT OR IGNORE INTO lockdown_overwrites (guild_id,channel_id,send_messages) VALUES (?,?,?)")
      .run(String(guildId), String(channelId), value === null ? null : Number(value));
  }

  lockedChannels(guildId) {
    return this.db.prepare("SELECT channel_id,send_messages FROM lockdown_overwrites WHERE guild_id=?")
      .all(String(guildId));
  }

  forgetLock(guildId, channelId) {
    this.db.prepare("DELETE FROM lockdown_overwrites WHERE guild_id=? AND channel_id=?")
      .run(String(guildId), String(channelId));
  }

  setAfk(guildId, userId, reason) {
    this.db.prepare(`INSERT INTO afk (guild_id,user_id,reason,created_at) VALUES (?,?,?,?)
      ON CONFLICT(guild_id,user_id) DO UPDATE SET reason=excluded.reason,created_at=excluded.created_at`)
      .run(String(guildId), String(userId), reason, Math.floor(Date.now() / 1000));
  }

  getAfk(guildId, userId) {
    return this.db.prepare("SELECT reason,created_at FROM afk WHERE guild_id=? AND user_id=?")
      .get(String(guildId), String(userId));
  }

  clearAfk(guildId, userId) {
    this.db.prepare("DELETE FROM afk WHERE guild_id=? AND user_id=?")
      .run(String(guildId), String(userId));
  }
}

const store = new Store(DB_FILE);
const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMembers,
    GatewayIntentBits.GuildModeration,
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent,
    GatewayIntentBits.GuildMessageReactions,
    GatewayIntentBits.GuildWebhooks,
  ],
});
const startedAt = Date.now();
const spamWindows = new Map();
const raidWindows = new Map();
const lastXp = new Map();
const webhookAuditSeen = new Set();
const PREFIX_COMMANDS = new Map();

function clampSetting(guildId, key, fallback, min, max) {
  const parsed = Number.parseInt(store.get(guildId, key, String(fallback)), 10);
  return Number.isFinite(parsed) ? Math.min(max, Math.max(min, parsed)) : fallback;
}

function embed(title, description, color = BRAND) {
  return new EmbedBuilder().setColor(color).setTitle(title).setDescription(description).setFooter({ text: "PKMI BOT • Community safety" });
}

async function reply(ctx, content, options = {}) {
  if (ctx.isChatInputCommand?.()) return ctx.reply({ content, ...options });
  return ctx.reply(content, options);
}

async function securityLog(guild, title, description, color = COLORS.danger) {
  const channelId = store.get(guild.id, "log_channel");
  const channel = channelId ? guild.channels.cache.get(channelId) : null;
  if (!channel?.isTextBased()) {
    console.warn(`[security] ${guild.name} (${guild.id}): ${title} — ${description}`);
    return;
  }
  try {
    await channel.send({ embeds: [embed(title, description, color)], allowedMentions: { parse: [] } });
  } catch (error) {
    console.error("Could not send security log", error);
  }
}

function hasModPermission(member, permission) {
  return Boolean(member?.permissions?.has(permission));
}

function isTrusted(member) {
  return store.whitelistHas(member.guild.id, member.id, member.roles.cache.map((role) => role.id))
    || hasModPermission(member, PermissionFlagsBits.ManageMessages)
    || member.id === member.guild.ownerId;
}

async function findAuditActor(guild, action, targetId) {
  try {
    const logs = await guild.fetchAuditLogs({ type: action, limit: 8 });
    const cutoff = Date.now() - 15000;
    const entry = logs.entries.find((item) =>
      item.target?.id === String(targetId) && item.createdTimestamp >= cutoff);
    return entry?.executor ?? null;
  } catch (error) {
    if (error.code === 50013) console.warn(`Missing View Audit Log permission in guild ${guild.id}`);
    else console.error(`Audit log lookup failed for guild ${guild.id}`, error);
    return null;
  }
}

async function monitorNuke(guild, action, targetId) {
  if (!store.enabled(guild.id, "nuke")) return;
  const actor = await findAuditActor(guild, action, targetId);
  if (!actor || actor.id === client.user?.id || actor.id === guild.ownerId) return;
  const member = await guild.members.fetch(actor.id).catch(() => null);
  if (!member || store.whitelistHas(guild.id, actor.id, member.roles.cache.map((role) => role.id))) return;
  const threshold = clampSetting(guild.id, "nuke_threshold", 3, 2, 10);
  const window = clampSetting(guild.id, "nuke_window", 20, 5, 120);
  const count = store.recordAction(guild.id, actor.id, action, window);
  let response = "No automatic action yet.";
  if (count >= threshold) {
    try {
      await member.timeout(60 * 60 * 1000, `PKMI anti-nuke: ${count} tracked actions in ${window}s`);
      response = "Actor timed out for 1 hour.";
    } catch (error) {
      response = "Timeout failed; check bot permissions and role order.";
      console.error("Anti-nuke action failed", error);
    }
    store.clearActions(guild.id, actor.id);
  }
  await securityLog(
    guild,
    "Anti-nuke activity",
    `Actor: <@${actor.id}> (\`${actor.id}\`)\nAction: \`${action}\`\nRecent actions: **${count}** in ${window}s\nResponse: ${response}`,
    count >= threshold ? COLORS.danger : COLORS.warning,
  );
}

async function lockGuild(guild, reason) {
  store.set(guild.id, "lockdown", "on");
  let locked = 0;
  let failed = 0;
  for (const channel of guild.channels.cache.values()) {
    if (channel.type !== ChannelType.GuildText && channel.type !== ChannelType.GuildAnnouncement) continue;
    const previous = channel.permissionOverwrites.cache.get(guild.roles.everyone.id)?.deny.has(PermissionFlagsBits.SendMessages)
      ? false
      : channel.permissionOverwrites.cache.get(guild.roles.everyone.id)?.allow.has(PermissionFlagsBits.SendMessages)
        ? true
        : null;
    store.rememberLock(guild.id, channel.id, previous);
    try {
      await channel.permissionOverwrites.edit(guild.roles.everyone, { SendMessages: false }, { reason });
      locked += 1;
    } catch (error) {
      failed += 1;
      console.error(`Failed to lock ${channel.id}`, error);
    }
  }
  return { locked, failed };
}

async function unlockGuild(guild, reason) {
  let restored = 0;
  let failed = 0;
  for (const row of store.lockedChannels(guild.id)) {
    const channel = guild.channels.cache.get(row.channel_id);
    if (!channel) {
      store.forgetLock(guild.id, row.channel_id);
      continue;
    }
    try {
      await channel.permissionOverwrites.edit(guild.roles.everyone, {
        SendMessages: row.send_messages === null ? null : Boolean(row.send_messages),
      }, { reason });
      store.forgetLock(guild.id, row.channel_id);
      restored += 1;
    } catch (error) {
      failed += 1;
      console.error(`Failed to restore ${channel.id}`, error);
    }
  }
  store.set(guild.id, "lockdown", store.lockedChannels(guild.id).length ? "on" : "off");
  return { restored, failed };
}

async function punishSpam(message) {
  const guild = message.guild;
  const member = message.member;
  store.addWarning(guild.id, member.id, client.user.id, "Automatic anti-spam violation");
  const strike = store.recordSpam(guild.id, member.id);
  try {
    if (strike <= 3) {
      await message.channel.send({ content: `${member} warning ${strike}/3 for spam.`, allowedMentions: { users: [member.id] } });
    } else if (strike === 4) {
      await member.timeout(20 * 60 * 1000, "Anti-spam: fourth violation");
      await message.channel.send(`${member} timed out for 20 minutes.`);
    } else if (strike === 5) {
      await member.kick("Anti-spam: repeated violations");
    } else {
      await member.ban({ reason: "Anti-spam: repeated violations", deleteMessageSeconds: 0 });
    }
  } catch (error) {
    console.error(`Anti-spam punishment failed for ${member.id}`, error);
  }
  await securityLog(guild, "Anti-spam action", `Member: <@${member.id}>\nStrike: **${strike}**`, COLORS.danger);
}

function pushWindow(map, key, now, duration) {
  const values = (map.get(key) || []).filter((value) => now - value <= duration);
  values.push(now);
  map.set(key, values);
  return values.length;
}

async function processAfk(message) {
  const ownStatus = store.getAfk(message.guild.id, message.author.id);
  if (ownStatus) {
    store.clearAfk(message.guild.id, message.author.id);
    await message.reply({ content: `Welcome back, ${message.author}. Your AFK status is cleared.`, allowedMentions: { repliedUser: false } }).catch(() => {});
  }
  let notified = 0;
  for (const user of message.mentions.users.values()) {
    if (notified >= 3) break;
    const afk = store.getAfk(message.guild.id, user.id);
    if (!afk) continue;
    const since = `<t:${afk.created_at}:R>`;
    await message.channel.send({
      content: `**${user.username}** is AFK (${since}): ${afk.reason}`,
      allowedMentions: { parse: [] },
    }).catch(() => {});
    notified += 1;
  }
}

const SERVER_PRESETS = {
  community: {
    roles: ["Member", "Staff", "Moderator"],
    categories: {
      "START HERE": [["welcome", "text"], ["rules", "text"], ["announcements", "text"]],
      COMMUNITY: [["general", "text"], ["media", "text"], ["off-topic", "text"]],
      VOICE: [["General Voice", "voice"]],
      "STAFF - PRIVATE": [["staff-chat", "text"], ["staff-logs", "text"]],
    },
  },
  gaming: {
    roles: ["Gamer", "Staff", "Moderator"],
    categories: {
      "START HERE": [["welcome", "text"], ["rules", "text"], ["announcements", "text"]],
      COMMUNITY: [["general", "text"], ["gaming-chat", "text"], ["looking-for-game", "text"]],
      MEDIA: [["clips-and-screenshots", "text"]],
      VOICE: [["Gaming Voice 1", "voice"], ["Gaming Voice 2", "voice"]],
      "STAFF - PRIVATE": [["staff-chat", "text"], ["staff-logs", "text"]],
    },
  },
  study: {
    roles: ["Student", "Tutor", "Staff"],
    categories: {
      "START HERE": [["welcome", "text"], ["rules", "text"], ["announcements", "text"]],
      "STUDY HALL": [["study-chat", "text"], ["questions", "text"], ["resources", "text"]],
      VOICE: [["Study Room 1", "voice"], ["Study Room 2", "voice"]],
      "STAFF - PRIVATE": [["staff-chat", "text"], ["staff-logs", "text"]],
    },
  },
};

async function buildServer(guild, presetName, actor) {
  const preset = SERVER_PRESETS[presetName];
  if (!preset) throw new Error("Choose one of: community, gaming, study.");
  const created = { roles: 0, categories: 0, channels: 0, failed: 0 };
  const roles = new Map();
  for (const name of preset.roles) {
    let role = guild.roles.cache.find((item) => item.name === name);
    if (!role) {
      try {
        role = await guild.roles.create({
          name,
          permissions: new PermissionsBitField(),
          reason: `PKMI server builder (${presetName}) by ${actor.tag}`,
        });
        created.roles += 1;
      } catch (error) {
        console.error(`Could not create role ${name}`, error);
        created.failed += 1;
      }
    }
    if (role) roles.set(name, role);
  }

  for (const [categoryName, channelDefs] of Object.entries(preset.categories)) {
    let category = guild.channels.cache.find(
      (channel) => channel.type === ChannelType.GuildCategory && channel.name === categoryName,
    );
    if (!category && categoryName === "STAFF - PRIVATE" && !roles.has("Staff")) {
      created.failed += 1;
      continue;
    }
    if (!category) {
      const overwrites = categoryName === "STAFF - PRIVATE"
        ? [
          { id: guild.roles.everyone.id, deny: [PermissionFlagsBits.ViewChannel] },
          { id: roles.get("Staff").id, allow: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.SendMessages] },
        ]
        : undefined;
      try {
        category = await guild.channels.create({
          name: categoryName,
          type: ChannelType.GuildCategory,
          permissionOverwrites: overwrites,
          reason: `PKMI server builder (${presetName}) by ${actor.tag}`,
        });
        created.categories += 1;
      } catch (error) {
        console.error(`Could not create category ${categoryName}`, error);
        created.failed += 1;
        continue;
      }
    }
    for (const [name, type] of channelDefs) {
      const existing = guild.channels.cache.find((channel) => channel.parentId === category.id && channel.name === name);
      if (existing) continue;
      const options = {
        name,
        parent: category.id,
        reason: `PKMI server builder (${presetName}) by ${actor.tag}`,
      };
      if (type === "voice") {
        options.type = ChannelType.GuildVoice;
      } else {
        options.type = ChannelType.GuildText;
        if (name === "rules" || name === "announcements") {
          options.permissionOverwrites = [
            { id: guild.roles.everyone.id, deny: [PermissionFlagsBits.SendMessages] },
            ...["Staff", "Moderator", "Tutor"]
              .filter((roleName) => roles.has(roleName))
              .map((roleName) => ({
                id: roles.get(roleName).id,
                allow: [PermissionFlagsBits.SendMessages],
              })),
          ];
        }
      }
      try {
        await guild.channels.create(options);
        created.channels += 1;
      } catch (error) {
        console.error(`Could not create channel ${name}`, error);
        created.failed += 1;
      }
    }
  }
  return created;
}

function registerPrefix(name, handler) {
  PREFIX_COMMANDS.set(name, handler);
}

function requirePermission(member, permission) {
  return member.permissions.has(permission);
}

registerPrefix("help", async ({ message, prefix }) => {
  const description = [
    `Prefix: \`${prefix}\` (or use slash commands).`,
    "**General:** ping, botinfo, serverinfo, afk, avatar, uptime",
    "**Moderation:** ban, kick, timeout, untimeout, warn, warnings, clear",
    "**Security:** antiraid, antinuke, antispam, antiscam, antiphishing, antilink, antiwebhook, security, lockdown, unlockdown, whitelist",
    "**Setup:** serverbuilder, welcome, goodbye, autorole, logs, webhook, backup, ticket",
    "**Community:** rank, giveaway, suggest, poll",
  ].join("\n");
  await message.reply({ embeds: [embed("PKMI BOT Commands", description)] });
});

registerPrefix("ping", async ({ message }) => message.reply(`Pong: ${client.ws.ping} ms`));
registerPrefix("botinfo", async ({ message }) => message.reply(
  `PKMI BOT • ${client.guilds.cache.size} server(s) • Node ${process.versions.node} • discord.js ${require("discord.js").version}`,
));
registerPrefix("serverinfo", async ({ message }) => message.reply(
  { embeds: [embed(message.guild.name, `Members: **${message.guild.memberCount}**\nChannels: **${message.guild.channels.cache.size}**\nRoles: **${message.guild.roles.cache.size}**`)] },
));
registerPrefix("avatar", async ({ message, args }) => {
  const member = message.mentions.members.first() || message.member;
  await message.reply(member.displayAvatarURL({ size: 1024 }));
});
registerPrefix("uptime", async ({ message }) => {
  const seconds = Math.floor((Date.now() - startedAt) / 1000);
  await message.reply(`Uptime: ${Math.floor(seconds / 86400)}d ${Math.floor((seconds % 86400) / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`);
});
registerPrefix("afk", async ({ message, rest }) => {
  const reason = (rest || "AFK").slice(0, 300);
  store.setAfk(message.guild.id, message.author.id, reason);
  await message.reply({ content: `${message.author}, I'll mark you AFK: **${reason}**`, allowedMentions: { users: [message.author.id] } });
});

registerPrefix("security", async ({ message, args }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.Administrator)) return message.reply("Administrator permission required.");
  const names = ["raid", "nuke", "spam", "scam", "phishing", "link", "webhook", "mention", "newbot"];
  if (args[0] === "config") {
    const ranges = {
      raid_count: [3, 30], raid_window: [5, 60], spam_count: [3, 15], spam_window: [3, 30],
      nuke_threshold: [2, 10], nuke_window: [5, 120], link_count: [2, 10], mention_count: [3, 20],
    };
    const key = args[1];
    const value = Number(args[2]);
    if (!ranges[key] || !Number.isInteger(value) || value < ranges[key][0] || value > ranges[key][1]) {
      return message.reply("Usage: `!security config KEY VALUE` (raid_count, raid_window, spam_count, spam_window, nuke_threshold, nuke_window, link_count, mention_count); limits are enforced.");
    }
    const storedKey = { nuke_threshold: "nuke_threshold", nuke_window: "nuke_window" }[key] || key;
    store.set(message.guild.id, storedKey, value);
    return message.reply(`Security setting \`${key}\` set to \`${value}\`.`);
  }
  if (["on", "off"].includes(args[0])) {
    for (const name of names) store.set(message.guild.id, `anti_${name}`, args[0]);
    return message.reply(`All security modules turned **${args[0]}**.`);
  }
  const lines = names.map((name) => `\`${name}\`: **${store.get(message.guild.id, `anti_${name}`, "off")}**`);
  lines.push(
    `raid: ${store.get(message.guild.id, "raid_count", "8")} joins / ${store.get(message.guild.id, "raid_window", "10")}s`,
    `spam: ${store.get(message.guild.id, "spam_count", "5")} messages / ${store.get(message.guild.id, "spam_window", "8")}s`,
    `nuke: ${store.get(message.guild.id, "nuke_threshold", "3")} actions / ${store.get(message.guild.id, "nuke_window", "20")}s`,
  );
  await message.reply({ embeds: [embed("PKMI Security Status", lines.join("\n"))] });
});

for (const name of ["antiraid", "antinuke", "antispam", "antiscam", "antiphishing", "antilink", "antiwebhook", "antimention", "antinewbot"]) {
  const moduleName = {
    antiraid: "raid", antinuke: "nuke", antispam: "spam", antiscam: "scam",
    antiphishing: "phishing", antilink: "link", antiwebhook: "webhook",
    antimention: "mention", antinewbot: "newbot",
  }[name];
  registerPrefix(name, async ({ message, args }) => {
    if (!requirePermission(message.member, PermissionFlagsBits.Administrator)) return message.reply("Administrator permission required.");
    const state = args[0]?.toLowerCase();
    if (!["on", "off", "status"].includes(state || "status")) return message.reply(`Usage: \`!${name} on|off|status\``);
    if (state && state !== "status") store.set(message.guild.id, `anti_${moduleName}`, state);
    await message.reply(`Anti-${moduleName} is **${store.get(message.guild.id, `anti_${moduleName}`, "off")}**.`);
  });
}

registerPrefix("whitelist", async ({ message, args }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.Administrator)) return message.reply("Administrator permission required.");
  const action = args[0]?.toLowerCase();
  if (action === "list") {
    const rows = store.whitelistList(message.guild.id);
    return message.reply(rows.length ? rows.map((row) => `${row.kind}: ${row.target_id}`).join("\n") : "Whitelist is empty.");
  }
  const member = message.mentions.members.first();
  const role = message.mentions.roles.first();
  const target = member || role;
  const rawUserId = args[1]?.match(/^\d{17,20}$/)?.[0];
  if ((!target && !rawUserId) || !["add", "remove"].includes(action)) {
    return message.reply("Usage: `!whitelist add|remove @member|@role|USER_ID` or `!whitelist list`.");
  }
  if (role && (role.id === message.guild.roles.everyone.id || role.managed)) return message.reply("That role cannot be whitelisted.");
  const targetId = target?.id || rawUserId;
  store.whitelistSet(message.guild.id, role ? "role" : "user", targetId, action === "add");
  await message.reply(`${target?.toString() || `user ID ${targetId}`} ${action === "add" ? "added to" : "removed from"} the security whitelist.`);
});

registerPrefix("serverbuilder", async ({ message, args }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.ManageGuild)
    || !requirePermission(message.member, PermissionFlagsBits.ManageChannels)
    || !requirePermission(message.member, PermissionFlagsBits.ManageRoles)) {
    return message.reply("Manage Server, Manage Channels and Manage Roles permissions required.");
  }
  const preset = args[0]?.toLowerCase() || "community";
  try {
    const result = await buildServer(message.guild, preset, message.author);
    await message.reply(`Builder \`${preset}\`: ${result.roles} roles, ${result.categories} categories, ${result.channels} channels created; ${result.failed} failed. Existing items were not edited or deleted.`);
  } catch (error) {
    await message.reply(error.message);
  }
});

registerPrefix("lockdown", async ({ message }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.Administrator)) return message.reply("Administrator permission required.");
  const result = await lockGuild(message.guild, `Lockdown by ${message.author.tag}`);
  await message.reply(`Lockdown enabled: ${result.locked} locked; ${result.failed} failed.`);
});
registerPrefix("unlockdown", async ({ message }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.Administrator)) return message.reply("Administrator permission required.");
  const result = await unlockGuild(message.guild, `Unlockdown by ${message.author.tag}`);
  await message.reply(`Lockdown restored: ${result.restored} channels; ${result.failed} failed.`);
});

registerPrefix("logs", async ({ message, args }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.ManageGuild)) return message.reply("Manage Server permission required.");
  const channel = message.mentions.channels.first();
  if (args[0] !== "set" || !channel?.isTextBased()) return message.reply("Usage: `!logs set #private-channel`.");
  if (channel.permissionsFor(message.guild.roles.everyone).has(PermissionFlagsBits.ViewChannel)) {
    return message.reply("Logs can contain message content; choose a channel hidden from @everyone.");
  }
  store.set(message.guild.id, "log_channel", channel.id);
  await message.reply(`Security and moderation logs set to ${channel}.`);
});

registerPrefix("welcome", async ({ message, args, rest }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.ManageGuild)) return message.reply("Manage Server permission required.");
  const channel = message.mentions.channels.first();
  if (args[0] !== "setup" || !channel?.isTextBased()) return message.reply("Usage: `!welcome setup #channel [message with {mention} and {server}]`.");
  store.set(message.guild.id, "welcome_channel", channel.id);
  const template = rest.replace(/^setup\s+<#[0-9]+>\s*/i, "");
  if (template) store.set(message.guild.id, "welcome_message", template);
  await message.reply(`Welcome channel set to ${channel}.`);
});

registerPrefix("goodbye", async ({ message, args, rest }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.ManageGuild)) return message.reply("Manage Server permission required.");
  const channel = message.mentions.channels.first();
  if (args[0] !== "setup" || !channel?.isTextBased()) return message.reply("Usage: `!goodbye setup #channel [message with {user} and {server}]`.");
  store.set(message.guild.id, "goodbye_channel", channel.id);
  const template = rest.replace(/^setup\s+<#[0-9]+>\s*/i, "");
  if (template) store.set(message.guild.id, "goodbye_message", template);
  await message.reply(`Goodbye channel set to ${channel}.`);
});

registerPrefix("autorole", async ({ message, args }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.ManageRoles)) return message.reply("Manage Roles permission required.");
  const role = message.mentions.roles.first();
  if (args[0] === "off") store.unset(message.guild.id, "autorole");
  else if (args[0] === "set" && role && !role.managed && role.position < message.guild.members.me.roles.highest.position) {
    store.set(message.guild.id, "autorole", role.id);
    return message.reply(`Autorole set to ${role}.`);
  } else return message.reply("Usage: `!autorole set @role` or `!autorole off`.");
  await message.reply("Autorole disabled.");
});

registerPrefix("webhook", async ({ message, args }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.ManageWebhooks)) return message.reply("Manage Webhooks permission required.");
  let hooks;
  try {
    hooks = await message.guild.fetchWebhooks();
  } catch {
    return message.reply("I need Manage Webhooks permission to inspect webhooks.");
  }
  let allowlist;
  try {
    allowlist = new Set(JSON.parse(store.get(message.guild.id, "allowed_webhooks", "[]")));
  } catch {
    allowlist = new Set();
  }
  const action = args[0]?.toLowerCase();
  if (action === "list") {
    const listed = hooks.filter((hook) => allowlist.has(hook.id)).map((hook) => `${hook.name} (${hook.id})`);
    return message.reply(listed.length ? listed.join("\n") : "No webhook is allowlisted.");
  }
  const id = args[1];
  if (!hooks.has(id) || !["allow", "remove"].includes(action)) {
    return message.reply("Usage: `!webhook allow WEBHOOK_ID`, `!webhook remove WEBHOOK_ID`, or `!webhook list`.");
  }
  if (action === "allow") allowlist.add(id);
  else allowlist.delete(id);
  store.set(message.guild.id, "allowed_webhooks", JSON.stringify([...allowlist]));
  await message.reply(`Webhook ${id} ${action === "allow" ? "allowed" : "removed from allowlist"}.`);
});

registerPrefix("timeout", async ({ message, args, rest }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.ModerateMembers)) return message.reply("Moderate Members permission required.");
  const target = message.mentions.members.first();
  const duration = args[1]?.match(/^(\d+)(s|m|h|d)$/i);
  if (!target || !duration) return message.reply("Usage: `!timeout @member 20m [reason]`.");
  const seconds = Number(duration[1]) * ({ s: 1, m: 60, h: 3600, d: 86400 }[duration[2].toLowerCase()]);
  if (seconds < 1 || seconds > 28 * 86400) return message.reply("Timeout must be between 1 second and 28 days.");
  await target.timeout(seconds * 1000, rest.slice(args[0].length + args[1].length + 2) || "No reason provided");
  await message.reply(`${target} timed out for ${duration[0]}.`);
});

registerPrefix("untimeout", async ({ message }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.ModerateMembers)) return message.reply("Moderate Members permission required.");
  const target = message.mentions.members.first();
  if (!target) return message.reply("Mention a member.");
  await target.timeout(null, `Timeout removed by ${message.author.tag}`);
  await message.reply(`Timeout removed for ${target}.`);
});

registerPrefix("warn", async ({ message, rest }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.ModerateMembers)) return message.reply("Moderate Members permission required.");
  const target = message.mentions.members.first();
  if (!target) return message.reply("Usage: `!warn @member reason`.");
  const reason = rest.replace(/<@!?\d+>/, "").trim() || "No reason provided";
  const count = store.addWarning(message.guild.id, target.id, message.author.id, reason);
  await message.reply(`${target} warned (${count} total): ${reason}`);
});

registerPrefix("warnings", async ({ message }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.ModerateMembers)) return message.reply("Moderate Members permission required.");
  const target = message.mentions.members.first();
  if (!target) return message.reply("Mention a member.");
  const rows = store.warnings(message.guild.id, target.id);
  await message.reply(rows.length ? rows.map((item, index) => `${index + 1}. <@${item.moderator_id}> — ${item.reason}`).join("\n") : "No warnings.");
});

registerPrefix("clear", async ({ message, args }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.ManageMessages)) return message.reply("Manage Messages permission required.");
  const count = Number.parseInt(args[0], 10);
  if (!Number.isInteger(count) || count < 1) return message.reply("Usage: `!clear 1-100`.");
  const deleted = await message.channel.bulkDelete(Math.min(count, 100), true);
  const notice = await message.channel.send(`Cleared ${deleted.size} messages.`);
  setTimeout(() => notice.delete().catch(() => {}), 5000).unref();
});

registerPrefix("ban", async ({ message, args }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.BanMembers)) return message.reply("Ban Members permission required.");
  const target = message.mentions.members.first();
  if (!target) return message.reply("Usage: `!ban @member [reason]`.");
  await target.ban({ reason: args.slice(1).join(" ") || `By ${message.author.tag}` });
  await message.reply(`Banned ${target.user.tag}.`);
});
registerPrefix("kick", async ({ message, args }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.KickMembers)) return message.reply("Kick Members permission required.");
  const target = message.mentions.members.first();
  if (!target) return message.reply("Usage: `!kick @member [reason]`.");
  await target.kick(args.slice(1).join(" ") || `By ${message.author.tag}`);
  await message.reply(`Kicked ${target.user.tag}.`);
});

registerPrefix("backup", async ({ message }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.Administrator)) return message.reply("Administrator permission required.");
  const guild = message.guild;
  const data = {
    format: 1,
    exportedAt: new Date().toISOString(),
    guild: { id: guild.id, name: guild.name },
    roles: guild.roles.cache.filter((role) => role.id !== guild.id && !role.managed).map((role) => ({
      name: role.name, color: role.hexColor, permissions: role.permissions.bitfield.toString(),
      position: role.position, hoist: role.hoist, mentionable: role.mentionable,
    })),
    channels: guild.channels.cache.map((channel) => ({
      id: channel.id, name: channel.name, type: channel.type, parent: channel.parent?.name ?? null,
      topic: channel.topic ?? null, position: channel.position,
      overwrites: channel.permissionOverwrites.cache.map((overwrite) => ({
        id: overwrite.id, type: overwrite.type, allow: overwrite.allow.bitfield.toString(),
        deny: overwrite.deny.bitfield.toString(),
      })),
    })),
    note: "Structure only: no messages, members, tokens, or automatic restore.",
  };
  await message.reply({
    content: "Server structure export (review before using; no automatic restore).",
    files: [{ attachment: Buffer.from(JSON.stringify(data, null, 2)), name: `pkmi-backup-${guild.id}.json` }],
  });
});

registerPrefix("ticket", async ({ message, args }) => {
  const action = args[0]?.toLowerCase() || "open";
  if (action === "setup") {
    if (!requirePermission(message.member, PermissionFlagsBits.ManageChannels)) return message.reply("Manage Channels permission required.");
    const category = message.channel.parent;
    if (!category) return message.reply("Run setup inside the ticket category.");
    store.set(message.guild.id, "ticket_category", category.id);
    return message.reply(`Ticket category set to ${category.name}.`);
  }
  if (action === "close") {
    if (!message.channel.topic?.startsWith("PKMI ticket:")) return message.reply("This is not a PKMI ticket.");
    const opener = message.channel.topic.split(":")[1];
    if (opener !== message.author.id && !requirePermission(message.member, PermissionFlagsBits.ManageChannels)) {
      return message.reply("Only the ticket opener or a channel manager can close it.");
    }
    await message.channel.delete(`Ticket closed by ${message.author.tag}`);
    return;
  }
  const categoryId = store.get(message.guild.id, "ticket_category");
  const category = categoryId ? message.guild.channels.cache.get(categoryId) : null;
  if (!category || category.type !== ChannelType.GuildCategory) return message.reply("Configure with `!ticket setup` inside a category first.");
  const channel = await message.guild.channels.create({
    name: `ticket-${message.author.username}`.toLowerCase().replace(/[^a-z0-9-]/g, "-").slice(0, 90),
    type: ChannelType.GuildText,
    parent: category.id,
    topic: `PKMI ticket:${message.author.id}`,
    permissionOverwrites: [
      { id: message.guild.roles.everyone.id, deny: [PermissionFlagsBits.ViewChannel] },
      { id: message.author.id, allow: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.SendMessages, PermissionFlagsBits.ReadMessageHistory] },
      { id: client.user.id, allow: [PermissionFlagsBits.ViewChannel, PermissionFlagsBits.ManageChannels, PermissionFlagsBits.SendMessages] },
    ],
    reason: `Ticket opened by ${message.author.tag}`,
  });
  await channel.send(`${message.author} Support ticket opened. Use \`!ticket close\` when done.`);
  await message.reply(`Ticket created: ${channel}`);
});

registerPrefix("suggest", async ({ message, rest }) => {
  if (!rest) return message.reply("Usage: `!suggest your idea`.");
  const channelId = store.get(message.guild.id, "suggestion_channel");
  const channel = channelId ? message.guild.channels.cache.get(channelId) : message.channel;
  if (!channel?.isTextBased()) return message.reply("Suggestion channel is invalid.");
  const sent = await channel.send({
    embeds: [embed("Community Suggestion", rest.slice(0, 3500)).setAuthor({ name: message.author.tag, iconURL: message.author.displayAvatarURL() })],
  });
  await sent.react("👍");
  await sent.react("👎");
  await message.reply("Suggestion submitted.");
});

registerPrefix("poll", async ({ message, rest }) => {
  if (!rest) return message.reply("Usage: `!poll question`.");
  const poll = await message.channel.send({ embeds: [embed("📊 Poll", rest.slice(0, 3500))] });
  await poll.react("👍");
  await poll.react("👎");
});

registerPrefix("giveaway", async ({ message, args, rest }) => {
  if (!requirePermission(message.member, PermissionFlagsBits.ManageGuild)) return message.reply("Manage Server permission required.");
  const duration = Number(args[0]);
  const prize = rest.slice(args[0]?.length || 0).trim();
  if (!Number.isInteger(duration) || duration < 10 || duration > 604800 || !prize) {
    return message.reply("Usage: `!giveaway SECONDS prize` (10 seconds to 7 days).");
  }
  const endsAt = Date.now() + duration * 1000;
  const giveaway = await message.channel.send({
    embeds: [embed("🎉 Giveaway", `Prize: **${prize}**\nReact with 🎉 to enter.\nEnds <t:${Math.floor(endsAt / 1000)}:R>.`, COLORS.warning)],
  });
  await giveaway.react("🎉");
  setTimeout(async () => {
    try {
      const finalMessage = await message.channel.messages.fetch(giveaway.id);
      const reaction = finalMessage.reactions.cache.get("🎉");
      const users = reaction ? (await reaction.users.fetch()).filter((user) => !user.bot) : new Map();
      const entrants = [...users.values()];
      await message.channel.send(entrants.length ? `🎉 <@${entrants[Math.floor(Math.random() * entrants.length)].id}> won **${prize}**!` : "Giveaway ended with no entries.");
    } catch (error) {
      console.error("Giveaway finalization failed", error);
    }
  }, duration * 1000).unref();
});

function slashCommands() {
  const securityChoices = ["raid", "nuke", "spam", "scam", "phishing", "link", "webhook", "mention", "newbot"];
  return [
    new SlashCommandBuilder().setName("ping").setDescription("Show bot latency"),
    new SlashCommandBuilder().setName("afk").setDescription("Set or clear AFK status")
      .addStringOption((option) => option.setName("reason").setDescription("Why you are away").setMaxLength(300)),
    new SlashCommandBuilder().setName("security").setDescription("Show or toggle server security modules")
      .setDefaultMemberPermissions(PermissionFlagsBits.Administrator)
      .addStringOption((option) => option.setName("module").setDescription("Security module").setRequired(true)
        .addChoices(...securityChoices.map((name) => ({ name, value: name }))))
      .addStringOption((option) => option.setName("state").setDescription("Turn module on or off").setRequired(true)
        .addChoices({ name: "status", value: "status" }, { name: "on", value: "on" }, { name: "off", value: "off" })),
    new SlashCommandBuilder().setName("whitelist").setDescription("Manage anti-nuke trusted users or roles")
      .setDefaultMemberPermissions(PermissionFlagsBits.Administrator)
      .addStringOption((option) => option.setName("action").setDescription("Whitelist action").setRequired(true)
        .addChoices({ name: "add", value: "add" }, { name: "remove", value: "remove" }, { name: "list", value: "list" }))
      .addUserOption((option) => option.setName("user").setDescription("Trusted user"))
      .addRoleOption((option) => option.setName("role").setDescription("Trusted role")),
    new SlashCommandBuilder().setName("serverbuilder").setDescription("Create a safe server layout preset")
      .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
      .addStringOption((option) => option.setName("preset").setDescription("Server layout").setRequired(true)
        .addChoices({ name: "community", value: "community" }, { name: "gaming", value: "gaming" }, { name: "study", value: "study" })),
    new SlashCommandBuilder().setName("lockdown").setDescription("Lock text channels and save existing permissions")
      .setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
    new SlashCommandBuilder().setName("unlockdown").setDescription("Restore permissions saved by lockdown")
      .setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
    new SlashCommandBuilder().setName("backup").setDescription("Download a structure-only server backup")
      .setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
    new SlashCommandBuilder().setName("timeout").setDescription("Timeout a member")
      .setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers)
      .addUserOption((option) => option.setName("user").setDescription("Member to timeout").setRequired(true))
      .addIntegerOption((option) => option.setName("minutes").setDescription("Duration in minutes").setMinValue(1).setMaxValue(40320).setRequired(true))
      .addStringOption((option) => option.setName("reason").setDescription("Reason").setMaxLength(500)),
    new SlashCommandBuilder().setName("ban").setDescription("Ban a member")
      .setDefaultMemberPermissions(PermissionFlagsBits.BanMembers)
      .addUserOption((option) => option.setName("user").setDescription("Member to ban").setRequired(true))
      .addStringOption((option) => option.setName("reason").setDescription("Reason").setMaxLength(500)),
  ].map((command) => command.toJSON());
}

client.once("ready", async () => {
  console.log(`Logged in as ${client.user.tag}; connected to ${client.guilds.cache.size} servers.`);
  try {
    const rest = new REST({ version: "10" }).setToken(TOKEN);
    await rest.put(Routes.applicationCommands(client.user.id), { body: slashCommands() });
    console.log("Slash commands registered.");
  } catch (error) {
    console.error("Could not register slash commands", error);
  }
  client.user.setActivity("community safety");
});

client.on("channelDelete", (channel) => {
  if (channel.guild) monitorNuke(channel.guild, AuditLogEvent.ChannelDelete, channel.id).catch(console.error);
});
client.on("roleDelete", (role) => monitorNuke(role.guild, AuditLogEvent.RoleDelete, role.id).catch(console.error));
client.on("guildBanAdd", (ban) => monitorNuke(ban.guild, AuditLogEvent.MemberBanAdd, ban.user.id).catch(console.error));
client.on("guildMemberRemove", async (member) => {
  monitorNuke(member.guild, AuditLogEvent.MemberKick, member.id).catch(console.error);
  const goodbyeId = store.get(member.guild.id, "goodbye_channel");
  const channel = goodbyeId ? member.guild.channels.cache.get(goodbyeId) : null;
  if (channel?.isTextBased()) {
    const template = store.get(member.guild.id, "goodbye_message", "{user} left {server}.");
    await channel.send(template.replaceAll("{user}", member.user.tag).replaceAll("{server}", member.guild.name)).catch(() => {});
  }
});

client.on("guildMemberAdd", async (member) => {
  if (member.user.bot) {
    monitorNuke(member.guild, AuditLogEvent.BotAdd, member.id).catch(console.error);
    if (store.enabled(member.guild.id, "newbot")
      && !store.whitelistHas(member.guild.id, member.id, member.roles.cache.map((role) => role.id))) {
      await member.ban({ reason: "PKMI anti-new-bot: bot is not whitelisted" }).catch((error) => console.error("Could not ban unknown bot", error));
    }
  }
  if (store.enabled(member.guild.id, "raid")) {
    const window = clampSetting(member.guild.id, "raid_window", 10, 5, 60);
    const threshold = clampSetting(member.guild.id, "raid_count", 8, 3, 30);
    const count = pushWindow(raidWindows, member.guild.id, Date.now(), window * 1000);
    if (count >= threshold && store.get(member.guild.id, "lockdown", "off") !== "on") {
      const result = await lockGuild(member.guild, "PKMI automatic anti-raid lockdown");
      await securityLog(member.guild, "Possible raid detected", `${count} users joined within ${window}s. Lockdown: ${result.locked} channels, ${result.failed} failures.`);
    }
  }
  const autoroleId = store.get(member.guild.id, "autorole");
  const autorole = autoroleId ? member.guild.roles.cache.get(autoroleId) : null;
  if (autorole && autorole.position < member.guild.members.me.roles.highest.position) {
    await member.roles.add(autorole, "PKMI autorole").catch((error) => console.error("Autorole failed", error));
  }
  const welcomeId = store.get(member.guild.id, "welcome_channel");
  const welcomeChannel = welcomeId ? member.guild.channels.cache.get(welcomeId) : null;
  if (welcomeChannel?.isTextBased()) {
    const template = store.get(member.guild.id, "welcome_message", "Welcome {mention} to {server}!");
    const content = template.replaceAll("{mention}", `<@${member.id}>`).replaceAll("{server}", member.guild.name);
    await welcomeChannel.send({ content, allowedMentions: { users: [member.id] } }).catch((error) => console.error("Welcome send failed", error));
  }
});

client.on("webhooksUpdate", async (channel) => {
  if (!store.enabled(channel.guild.id, "nuke")) return;
  for (const action of [AuditLogEvent.WebhookCreate, AuditLogEvent.WebhookDelete]) {
    try {
      const logs = await channel.guild.fetchAuditLogs({ type: action, limit: 5 });
      const entry = logs.entries.find((item) => item.createdTimestamp >= Date.now() - 15000 && !webhookAuditSeen.has(item.id));
      if (!entry?.target?.id) continue;
      webhookAuditSeen.add(entry.id);
      if (webhookAuditSeen.size > 500) webhookAuditSeen.delete(webhookAuditSeen.values().next().value);
      await monitorNuke(channel.guild, action, entry.target.id);
    } catch (error) {
      console.error("Webhook audit check failed", error);
    }
  }
});

client.on("messageCreate", async (message) => {
  if (!message.guild || message.author.bot) return;
  const guildId = message.guild.id;
  if (store.get(0, `blacklist_${message.author.id}`) === "add") return;
  if (store.get(0, "maintenance", "off") === "on" && message.author.id !== OWNER_ID) return;
  const prefix = store.get(guildId, "prefix", "!");
  const isCommand = message.content.startsWith(prefix);
  if (message.webhookId && store.enabled(guildId, "webhook")) {
    let allowed;
    try {
      allowed = new Set(JSON.parse(store.get(guildId, "allowed_webhooks", "[]")));
    } catch {
      allowed = new Set();
    }
    if (!allowed.has(message.webhookId)) {
      await message.delete().catch(() => {});
      await securityLog(message.guild, "Blocked unapproved webhook", `Webhook \`${message.webhookId}\` in <#${message.channelId}>.`);
      return;
    }
  }

  if (message.member) await processAfk(message);
  if (isCommand) {
    const body = message.content.slice(prefix.length).trim();
    const [name, ...args] = body.split(/\s+/);
    const handler = PREFIX_COMMANDS.get(name?.toLowerCase());
    if (handler) {
      try {
        await handler({ message, args, rest: body.slice(name.length).trim(), prefix });
      } catch (error) {
        console.error(`Command ${name} failed`, error);
        await message.reply("Command failed. Check bot permissions, role hierarchy, and logs.").catch(() => {});
      }
    }
  }

  if (!message.member || isTrusted(message.member)) return;
  const content = message.content.toLowerCase();
  const urls = content.match(/https?:\/\/\S+/g) || [];
  const settings = {
    spamCount: clampSetting(guildId, "spam_count", 5, 3, 15),
    spamWindow: clampSetting(guildId, "spam_window", 8, 3, 30),
    linkCount: clampSetting(guildId, "link_count", 3, 2, 10),
    mentionCount: clampSetting(guildId, "mention_count", 5, 3, 20),
  };
  let reason = "";
  if (store.enabled(guildId, "spam")) {
    const count = pushWindow(spamWindows, `${guildId}:${message.author.id}`, Date.now(), settings.spamWindow * 1000);
    if (count >= settings.spamCount) {
      reason = "spam";
      await message.delete().catch(() => {});
      spamWindows.delete(`${guildId}:${message.author.id}`);
      await punishSpam(message);
    }
  }
  if (!reason && store.enabled(guildId, "link") && urls.length >= settings.linkCount) reason = "link spam";
  if (!reason && store.enabled(guildId, "phishing")
    && /(discordnitro\.|dicsord\.|discrod\.|grabify\.|iplogger\.|free-nitro)/i.test(content)) reason = "suspicious link";
  if (!reason && store.enabled(guildId, "scam")
    && /(seed phrase|double your money|send crypto|crypto investment|pay first)/i.test(content)) reason = "scam pattern";
  if (!reason && store.enabled(guildId, "mention") && message.mentions.users.size >= settings.mentionCount) reason = "mass mention";
  if (reason) {
    await message.delete().catch(() => {});
    await securityLog(message.guild, "Automatic security action", `Member: <@${message.author.id}>\nRule: \`${reason}\`\nChannel: <#${message.channelId}>`);
  }
});

client.on("messageDelete", async (message) => {
  if (!message.guild || message.author?.bot) return;
  const channelId = store.get(message.guild.id, "log_channel");
  const channel = channelId ? message.guild.channels.cache.get(channelId) : null;
  if (!channel?.isTextBased()) return;
  const content = message.content?.slice(0, 1500) || "[No cached text]";
  await channel.send({
    embeds: [embed("Message deleted", `Author: <@${message.author?.id ?? "unknown"}>\nChannel: <#${message.channelId}>\nContent: ${content}`, COLORS.warning)],
    allowedMentions: { parse: [] },
  }).catch((error) => console.error("Delete log failed", error));
});

client.on("messageUpdate", async (before, after) => {
  if (!after.guild || after.author?.bot || before.content === after.content) return;
  const channelId = store.get(after.guild.id, "log_channel");
  const channel = channelId ? after.guild.channels.cache.get(channelId) : null;
  if (!channel?.isTextBased()) return;
  await channel.send({
    embeds: [embed("Message edited", `Author: <@${after.author.id}>\nChannel: <#${after.channelId}>\nBefore: ${(before.content || "[No cached text]").slice(0, 800)}\nAfter: ${(after.content || "[No text]").slice(0, 800)}`)],
    allowedMentions: { parse: [] },
  }).catch((error) => console.error("Edit log failed", error));
});

client.on("interactionCreate", async (interaction) => {
  if (!interaction.isChatInputCommand() || !interaction.guild) return;
  try {
    const { commandName } = interaction;
    if (commandName === "ping") return interaction.reply({ content: `Pong: ${client.ws.ping} ms`, ephemeral: true });
    if (commandName === "afk") {
      const reason = interaction.options.getString("reason") || "AFK";
      store.setAfk(interaction.guild.id, interaction.user.id, reason);
      return interaction.reply({ content: `AFK set: ${reason}`, ephemeral: true });
    }
    if (commandName === "security") {
      const moduleName = interaction.options.getString("module", true);
      const state = interaction.options.getString("state", true);
      if (state !== "status") store.set(interaction.guild.id, `anti_${moduleName}`, state);
      return interaction.reply({ content: `Anti-${moduleName}: **${store.get(interaction.guild.id, `anti_${moduleName}`, "off")}**`, ephemeral: true });
    }
    if (commandName === "whitelist") {
      const action = interaction.options.getString("action", true);
      const user = interaction.options.getUser("user");
      const role = interaction.options.getRole("role");
      if (action === "list") {
        const rows = store.whitelistList(interaction.guild.id);
        return interaction.reply({ content: rows.map((row) => `${row.kind}: ${row.target_id}`).join("\n") || "Whitelist is empty.", ephemeral: true });
      }
      if (Boolean(user) === Boolean(role)) return interaction.reply({ content: "Choose exactly one user or role.", ephemeral: true });
      if (role && (role.id === interaction.guild.roles.everyone.id || role.managed)) return interaction.reply({ content: "That role cannot be allowlisted.", ephemeral: true });
      store.whitelistSet(interaction.guild.id, role ? "role" : "user", (role || user).id, action === "add");
      return interaction.reply({ content: `${role || user} ${action === "add" ? "added to" : "removed from"} whitelist.`, ephemeral: true });
    }
    if (commandName === "serverbuilder") {
      const member = await interaction.guild.members.fetch(interaction.user.id);
      if (!member.permissions.has(PermissionFlagsBits.ManageGuild)
        || !member.permissions.has(PermissionFlagsBits.ManageChannels)
        || !member.permissions.has(PermissionFlagsBits.ManageRoles)) {
        return interaction.reply({ content: "Manage Server, Manage Channels and Manage Roles permissions required.", ephemeral: true });
      }
      const preset = interaction.options.getString("preset", true);
      await interaction.deferReply({ ephemeral: true });
      const result = await buildServer(interaction.guild, preset, interaction.user);
      return interaction.editReply(`Builder \`${preset}\`: ${result.roles} roles, ${result.categories} categories, ${result.channels} channels created; ${result.failed} failed. Existing items were untouched.`);
    }
    if (commandName === "lockdown" || commandName === "unlockdown") {
      await interaction.deferReply({ ephemeral: true });
      const result = commandName === "lockdown"
        ? await lockGuild(interaction.guild, `Lockdown by ${interaction.user.tag}`)
        : await unlockGuild(interaction.guild, `Unlockdown by ${interaction.user.tag}`);
      return interaction.editReply(commandName === "lockdown"
        ? `Lockdown enabled: ${result.locked} locked; ${result.failed} failed.`
        : `Restored ${result.restored} channels; ${result.failed} failed.`);
    }
    if (commandName === "backup") {
      const guild = interaction.guild;
      const data = {
        format: 1,
        exportedAt: new Date().toISOString(),
        guild: { id: guild.id, name: guild.name },
        roles: guild.roles.cache.filter((role) => role.id !== guild.id && !role.managed).map((role) => ({
          name: role.name, color: role.hexColor, permissions: role.permissions.bitfield.toString(),
          position: role.position, hoist: role.hoist, mentionable: role.mentionable,
        })),
        channels: guild.channels.cache.map((channel) => ({
          name: channel.name, type: channel.type, parent: channel.parent?.name ?? null,
          topic: channel.topic ?? null, position: channel.position,
          overwrites: channel.permissionOverwrites.cache.map((overwrite) => ({
            id: overwrite.id, type: overwrite.type, allow: overwrite.allow.bitfield.toString(), deny: overwrite.deny.bitfield.toString(),
          })),
        })),
        note: "Structure only. No messages, member data, secrets, or automatic restore.",
      };
      return interaction.reply({
        content: "Private structure export. Keep the attachment secure.",
        files: [{ attachment: Buffer.from(JSON.stringify(data, null, 2)), name: `pkmi-backup-${guild.id}.json` }],
        ephemeral: true,
      });
    }
    if (commandName === "timeout") {
      const user = interaction.options.getUser("user", true);
      const minutes = interaction.options.getInteger("minutes", true);
      const reason = interaction.options.getString("reason") || "No reason provided";
      const member = await interaction.guild.members.fetch(user.id);
      await member.timeout(minutes * 60 * 1000, reason);
      return interaction.reply({ content: `${user.tag} timed out for ${minutes} minutes.`, ephemeral: true });
    }
    if (commandName === "ban") {
      const user = interaction.options.getUser("user", true);
      const reason = interaction.options.getString("reason") || "No reason provided";
      await interaction.guild.members.ban(user.id, { reason });
      return interaction.reply({ content: `${user.tag} banned.`, ephemeral: true });
    }
  } catch (error) {
    console.error(`Slash command ${interaction.commandName} failed`, error);
    const content = "Command failed. Check permissions, role hierarchy, and bot logs.";
    if (interaction.deferred || interaction.replied) await interaction.followUp({ content, ephemeral: true }).catch(() => {});
    else await interaction.reply({ content, ephemeral: true }).catch(() => {});
  }
});

client.on("error", (error) => console.error("Discord client error", error));
process.on("SIGINT", () => {
  store.db.close();
  client.destroy();
  process.exit(0);
});
process.on("SIGTERM", () => {
  store.db.close();
  client.destroy();
  process.exit(0);
});

if (require.main === module) {
  if (!TOKEN) {
    throw new Error("DISCORD_TOKEN is missing. Copy .env.example to .env and set your bot token.");
  }
  client.login(TOKEN).catch((error) => {
    console.error("Discord login failed", error);
    store.db.close();
    process.exitCode = 1;
  });
}

module.exports = { Store, buildServer, lockGuild, unlockGuild, store };
