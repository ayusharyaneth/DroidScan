# Deployment — Hosting on a VPS (Ubuntu 22.04/24.04)

Any small VPS (1 vCPU / 1 GB RAM) works. The bot polls Telegram's API
outbound — **no open ports, domain, TLS certificate, or reverse proxy is
required**. The install directory is kept in an `APP_DIR` variable so you
cannot mistype it; it is set to the Linux-standard `/opt` location. All steps
assume a **normal (non-root) user with sudo rights** — the default on most
VPS providers. Privileged commands are prefixed with `sudo`.

## 1. Get a VPS

Any Ubuntu 22.04/24.04 VPS works. Connect with the user your provider gave you:

```bash
ssh user@YOUR_VPS_IP
```

## 2. Install Node.js 20+ and set the install directory

The bot requires Node ≥ 20.15 (tested on Node 24):

```bash
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo bash -
sudo apt-get install -y nodejs git
node --version   # must be v20.15 or newer

# nano is used in step 4 to edit the secrets file (skip if already installed):
sudo apt update && sudo apt install nano
```

Create the install directory **owned by your user** (so the next steps need no
sudo), and set the `APP_DIR` variable:

```bash
sudo mkdir -p /opt/droidscan-bot
sudo chown $USER:$USER /opt/droidscan-bot
export APP_DIR=/opt/droidscan-bot
```

> The `APP_DIR` variable only lives in your current SSH session — if you
> reconnect, re-run the `export` line. Prefer a different location (e.g.
> `/srv/droidscan-bot`)? Change the variable and the `mkdir`/`chown`
> paths to match; the rest of the guide adapts.

## 3. Clone the project and install dependencies

The repository is public, so cloning needs **no account or authentication**:

```bash
git clone https://github.com/ayusharyaneth/DroidScan.git "$APP_DIR"
cd "$APP_DIR"
npm ci
npm run typecheck
npm test
```

All 124 tests should pass. You only ever need GitHub credentials on the VPS if
you want to `git push` from there (updates normally flow PC → GitHub →
`git pull` on the VPS).

⚠️ **Never commit your `.env` file** — create it directly on the VPS (next
step). The repo is public: everything in Git history is world-readable, so the
only acceptable place for secrets is the `.env` file on the machine that runs
the bot.

## 4. Create the secrets file on the VPS

```bash
nano "$APP_DIR/.env"
```

Minimum required content:

```
TELEGRAM_BOT_TOKEN=...        # from @BotFather on Telegram
VIRUSTOTAL_API_KEY=...        # from virustotal.com/gui/my-apikey (free tier is enough)
AUTHORIZED_IDS=your_telegram_user_id   # send /id to the bot to discover it
# optional:
NVIDIA_API_KEY=...            # from build.nvidia.com — enables AI summaries
```

Every other option (upload policy, verdict thresholds, poll intervals, size
caps, concurrency limits) has a safe default — see
[configuration.md](configuration.md) for the full list.

Lock the file down:

```bash
chmod 600 "$APP_DIR/.env"
```

## 5. Run it under systemd (auto-start, auto-restart)

Create a dedicated service user (the bot itself must not run as your login
user or root):

```bash
sudo useradd -r -s /usr/sbin/nologin droidscan
sudo chown -R droidscan:droidscan "$APP_DIR"
```

Create the service — the heredoc inserts your `$APP_DIR` automatically:

```bash
sudo tee /etc/systemd/system/droidscan-bot.service > /dev/null <<EOF
[Unit]
Description=DroidScan Android APK security scanner Telegram bot
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=$APP_DIR
ExecStart=/usr/bin/node $APP_DIR/node_modules/tsx/dist/cli.mjs $APP_DIR/src/main.ts
Restart=on-failure
RestartSec=5
User=droidscan
Group=droidscan
EnvironmentFile=$APP_DIR/.env

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now droidscan-bot
systemctl status droidscan-bot     # should say "active (running)"
journalctl -u droidscan-bot -f     # live logs (Ctrl+C to exit; use sudo if empty)
```

Check the generated unit looks right before starting (`cat
/etc/systemd/system/droidscan-bot.service`) — every path in it must be
the absolute real path, because systemd does not expand `~` or `$APP_DIR` on
its own; the heredoc above already did that for you.

The log line `{"event":"bot.started"}` means the bot is live. From this point
on, sending an APK to your bot in Telegram produces the full VirusTotal report
in the same chat — no commands needed.

## 6. Test it

On Telegram, send an APK (≤ 20 MB) as a document to your bot. Expect:

1. `⏳ APK received — downloading…`
2. `⏳ SHA-256: …` (instant for files VirusTotal knows, minutes for new ones)
3. The full report with verdict, engine counts and the VirusTotal link
4. (if NVIDIA NIM configured) a `🤖 AI analysis` follow-up message

The same flow is visible in the logs: `bot.apk_received` → `scan.started` →
`scan.completed`.

## Day-2 operations

After a reconnect, re-run `export APP_DIR=/opt/droidscan-bot` first.

| Task | Command |
| --- | --- |
| View logs | `journalctl -u droidscan-bot -f` |
| Restart | `sudo systemctl restart droidscan-bot` |
| Stop | `sudo systemctl stop droidscan-bot` |
| Update code | see [Updating the bot](#updating-the-bot) below |
| Change config | `sudo nano "$APP_DIR/.env"`, then `sudo systemctl restart droidscan-bot` |

## Updating the bot

This is the **verified-working** update procedure — tested on a real VPS where
a plain `git pull` fails (force-pushed history) and the repo directory is
owned by `droidscan` (git's ownership guard). Paste the whole block:

```bash
# A) Allow git to operate on the repo owned by droidscan
sudo git config --global --add safe.directory /opt/droidscan-bot

# B) Make sure the directory IS a git repo pointing at GitHub
#    (if it already is a repo, these are no-ops)
cd /opt/droidscan-bot
sudo git init -q
sudo git remote remove origin 2>/dev/null
sudo git remote add origin https://github.com/ayusharyaneth/DroidScan.git

# C) Download and force-align the code to GitHub
sudo git fetch origin
sudo git reset --hard origin/main

# D) Verify — this MUST show the latest commit from GitHub
sudo git log --oneline -1

# E) Refresh dependencies and restart the bot
sudo npm ci
sudo systemctl restart droidscan-bot

# F) Confirm
systemctl status droidscan-bot --no-pager | head -3
sudo journalctl -u droidscan-bot -n 10 --no-pager
```

What to check:

- **Step D must print the same commit hash as GitHub's `main`.** If it errors
  instead, stop and debug (paste the error).
- Step F should show `active (running)` and the `{"event":"bot.started"}`
  log line. The `sudo` on `journalctl` matters: the bot logs as the
  `droidscan` user, and a plain `journalctl` hides other users' entries.
- Your `.env` is untracked and is **never touched** by `git reset --hard`.
- If tests in a future version fail, the old code is still one commit away:
  `sudo git reset --hard origin/main~1` + restart rolls back.

## Security hardening checklist

- [ ] The bot runs as the dedicated `droidscan` user (done above) — never as your
      login user or root
- [ ] `.env` is `chmod 600` and owned by `droidscan` (edit it with
      `sudo nano "$APP_DIR/.env"` from now on)
- [ ] `AUTHORIZED_IDS` lists only your own ids — this is the gate that stops
      strangers from spending your VirusTotal quota. With a public repo anyone
      can find the bot's name in the code and message it, so this allowlist is
      your only access control: prefer **user ids** over group-chat ids, and
      treat unauthorized-message spam as expected background noise
      (`UNAUTHORIZED_REPLY=false` silences the replies if it gets noisy)
- [ ] Keep the VPS patched: `sudo apt update && sudo apt upgrade` regularly
      (or enable `unattended-upgrades`)
- [ ] Firewall: the bot only makes **outbound** HTTPS calls, so you can default-
      deny all inbound ports except SSH: `sudo ufw default deny incoming && sudo ufw allow OpenSSH && sudo ufw enable`
- [ ] If the APKs are confidential, set `ALLOW_UPLOADS=false` (hash-lookup mode)
- [ ] Never put secrets anywhere in the repository — it is public, so every
      file, every commit, and the full Git history are world-readable. Secrets
      live only in `.env` on the machines that need them

## Self-hosted Telegram Bot API (for > 20 MB APKs)

Telegram's hosted `api.telegram.org` caps bot downloads at **20 MB**. To scan
larger APKs (up to **650 MB**, VirusTotal's large-file upload API limit), run
Telegram's official `telegram-bot-api` server alongside the bot.

1. Obtain `TELEGRAM_API_ID` and `TELEGRAM_API_HASH` from
   [my.telegram.org](https://my.telegram.org).
2. Run `telegram-bot-api` (example using Docker bound to `127.0.0.1:8081`):

```bash
sudo mkdir -p /var/lib/telegram-bot-api
sudo docker run -d --name telegram-bot-api --restart unless-stopped \
  -p 127.0.0.1:8081:8081 \
  -v /var/lib/telegram-bot-api:/var/lib/telegram-bot-api \
  -e TELEGRAM_API_ID=YOUR_API_ID \
  -e TELEGRAM_API_HASH=YOUR_API_HASH \
  -e TELEGRAM_LOCAL=true \
  aiogram/telegram-bot-api:latest
```

3. Update `/opt/droidscan-bot/.env`:

```bash
TELEGRAM_API_BASE=http://127.0.0.1:8081
# Optional if --local is enabled and droidscan can read /var/lib/telegram-bot-api:
# TELEGRAM_LOCAL_FILE_ROOT=/var/lib/telegram-bot-api
# Defaults to 100 MB (104857600) when TELEGRAM_API_BASE is self-hosted; max 650 MB:
MAX_APK_BYTES=104857600
VT_UPLOAD_TIMEOUT_SECONDS=300
TELEGRAM_DOWNLOAD_TIMEOUT_SECONDS=300
```

4. Ensure sufficient disk space for `/tmp` and `/var/lib/telegram-bot-api`
   (at least `MAX_CONCURRENT_SCANS × MAX_APK_BYTES × 2` free space; e.g. ≥ 1 GB
   free for 100 MB APKs with `MAX_CONCURRENT_SCANS=2`).
5. Restart the bot: `sudo systemctl restart droidscan-bot`.

> Note: When switching from `api.telegram.org` to a self-hosted Bot API server,
> call `logOut` on `api.telegram.org` once if Telegram requires migrating your
> bot session, or wait 10 minutes before starting polling on the new server.

## Troubleshooting

- **`Are you root?` / `Permission denied` on apt commands** → you forgot the
  `sudo` prefix. Every command in this guide that touches system state
  (`apt`, `mkdir /opt`, `useradd`, `systemctl`, writing to `/etc`) needs it.
- **`mkdir: cannot create directory '/opt': Permission denied` without sudo
  (or clone into `/opt` fails)** → you are running this on **Windows or
  macOS**, not on the Ubuntu VPS. `/opt` is Linux-only — run these commands on
  the VPS over SSH (step 1); on Ubuntu, `/opt` always exists.
- **`Invalid configuration: ...` at start** → a variable is missing/typo'd in
  `.env`; the error names exactly which ones.
- **`Call to 'getMe' failed! (401 ...)`** → wrong `TELEGRAM_BOT_TOKEN`.
- **`VirusTotal rejected the API key (HTTP 401)`** in scan logs → wrong
  `VIRUSTOTAL_API_KEY`.
- **`authorizedIds` empty / every scan unauthorized** → `AUTHORIZED_IDS` is
  missing or malformed (comma-separated numeric ids; send `/id` to the bot to
  discover yours).
- **Nothing happens at all** → check the bot was started (`systemctl status`)
  and that you sent the file as a *document* (attachment), not a photo, and
  that the filename ends in `.apk`.
- **Service start fails with `No such file or directory` on `ExecStart`** →
  `APP_DIR` was different when the unit was generated than where the repo
  actually is. Fix the paths in
  `/etc/systemd/system/droidscan-bot.service`, then
  `sudo systemctl daemon-reload`.
