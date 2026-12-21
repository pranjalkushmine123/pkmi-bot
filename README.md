# PKMI BOT

PKMI BOT is a Discord community safety and server setup bot. The bot itself is implemented in JavaScript (`index.js`); `main.py` is a small Python launcher that starts Node.js.

It includes opt-in anti-raid and anti-nuke controls, spam/link/phishing filters, AFK status, moderation, persistent SQLite settings, protected lockdown/restore, webhook allowlisting, tickets, welcome/goodbye, role setup and safe community/gaming/study server-builder presets.

**This is a defensive moderation bot.** It does not contain commands to raid, destroy, hijack, or take over servers or bots. Server builder only creates missing channels/categories/roles and does not delete or alter existing items.

## Requirements and setup

- Node.js **22.13 or newer** (uses built-in `node:sqlite`)
- Python 3 (only needed to use the `main.py` launcher)
- A Discord bot application and token

1. In the Discord Developer Portal, enable **Server Members Intent** and **Message Content Intent**.
2. Invite the bot with `bot` and `applications.commands` scopes. Grant only the permissions you use. Anti-nuke needs **View Audit Log** and **Moderate Members**; server builder needs **Manage Channels**, **Manage Roles**, and **Manage Server**.
3. Copy `.env.example` to `.env`. Add `DISCORD_TOKEN` and your own Discord user ID as `OWNER_ID`. Never publish `.env`.
4. Install and start:

   ```sh
   npm install
   python main.py
   ```

   Or start JavaScript directly with `npm start`.

Slash commands register when the bot connects. SQLite data is stored in `data/pkmi.sqlite3` with WAL journaling. Keep this database private; it stores server settings, whitelist entries, AFK status, moderation warnings, security-event counts and original lockdown permissions.

## Commands

Use the default `!` prefix or available slash commands.

- **General/community:** `!help`, `!ping`, `!botinfo`, `!serverinfo`, `!afk [reason]`, `!avatar`, `!uptime`, `!suggest`, `!poll`, `!giveaway SECONDS prize`
- **Moderation:** `!ban @member`, `!kick @member`, `!timeout @member 20m`, `!untimeout @member`, `!warn @member reason`, `!warnings @member`, `!clear 50`
- **Security:** `!antiraid on|off`, `!antinuke on|off`, `!antispam on|off`, `!antiscam on|off`, `!antiphishing on|off`, `!antilink on|off`, `!antiwebhook on|off`, `!antimention on|off`, `!antinewbot on|off`, `!security status`, `!security config KEY VALUE`, `!whitelist add|remove @member|@role|USER_ID`
- **Server setup:** `!serverbuilder community|gaming|study`, `!logs set #private-channel`, `!welcome setup #channel`, `!goodbye setup #channel`, `!autorole set @role`, `!ticket setup`, `!ticket`, `!ticket close`, `!webhook allow|remove WEBHOOK_ID`, `!webhook list`, `!backup`
- **Lockdown:** `!lockdown`, `!unlockdown`

Server-builder presets create no-permission roles, a basic channel layout, read-only rules/announcement channels, and a private staff category. Existing items are skipped. The private staff category is not created publicly if its Staff role cannot be created.

## Security behavior

- Anti-raid defaults to 8 joins in 10 seconds. It saves each text channel's previous @everyone send-message permission and locks channels. Lockdown stays in place until an administrator runs `!unlockdown`; failed restorations remain recorded for retry.
- Anti-nuke records channel/role deletion, bans, kicks, bot additions and webhook creation/deletion. It alerts the configured private log channel and attempts a one-hour timeout after the configured threshold. Discord audit-log delays and role hierarchy still apply.
- Anti-spam defaults to 5 messages in 8 seconds. Three strikes warn, the fourth times out for 20 minutes, the fifth kicks, later strikes ban. Strike count is separate from manual moderator warnings and resets after 30 days without a violation.
- Anti-webhook deletes posts from webhooks not explicitly allowlisted. Add existing server webhooks with `!webhook allow WEBHOOK_ID`.
- AFK notices are per-server, clear when the member speaks, and notify when mentioned.
- Message edit/delete logs include message content. Configure `!logs set` only to a channel hidden from @everyone.
- Backups are structure-only JSON exports; they do not contain messages, member data, secrets, or an automatic restore process.

Threshold configuration examples: `!security config raid_count 8`, `raid_window 10`, `spam_count 5`, `spam_window 8`, `nuke_threshold 3`, `nuke_window 20`, `link_count 3`, `mention_count 5`. Values are range-checked; use `!security status` to view module states.
