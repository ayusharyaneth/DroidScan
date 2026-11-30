<div align="center">

# 🛡️ DroidScan v0.1

### Telegram-Based Android APK Security Scanner Powered by VirusTotal

<p align="center">
  <a href="https://github.com/ayusharyaneth/DroidScan/stargazers"><img src="https://img.shields.io/github/stars/ayusharyaneth/DroidScan?style=for-the-badge&logo=github&color=yellow" alt="GitHub Stars"/></a>
  <a href="https://github.com/ayusharyaneth/DroidScan/forks"><img src="https://img.shields.io/github/forks/ayusharyaneth/DroidScan?style=for-the-badge&logo=github&color=blue" alt="GitHub Forks"/></a>
  <a href="https://github.com/ayusharyaneth/DroidScan/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ayusharyaneth/DroidScan/ci.yml?style=for-the-badge&logo=githubactions&logoColor=white&label=CI" alt="CI Status"/></a>
  <img src="https://img.shields.io/badge/Node.js-%E2%89%A520.15-339933?style=for-the-badge&logo=node.js&logoColor=white" alt="Node.js >= 20.15"/>
  <img src="https://img.shields.io/badge/TypeScript-5.6-3178C6?style=for-the-badge&logo=typescript&logoColor=white" alt="TypeScript 5.6"/>
  <img src="https://img.shields.io/badge/VirusTotal-API%20v3-394EFF?style=for-the-badge&logo=virustotal&logoColor=white" alt="VirusTotal API v3"/>
  <a href="#testing-and-quality"><img src="https://img.shields.io/badge/Tests-124%20Passing-2ea44f?style=for-the-badge&logo=vitest&logoColor=white" alt="124 Tests Passing"/></a>
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-555555?style=for-the-badge" alt="Platform"/>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-00b894?style=for-the-badge" alt="MIT License"/></a>
</p>

<p align="center">
  Send an <code>.apk</code> file to your Telegram bot and receive a structured VirusTotal verdict report in the same chat.<br>
  Built with <b>Node.js</b>, <b>TypeScript</b>, and <b>grammY</b> — streaming-first, sandbox-free, and ready for self-hosted VPS deployment.
</p>

<p align="center">
  <a href="#installation-and-quick-start">Quick Start</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#configuration">Configuration</a> •
  <a href="#large-apk-support--20-mb">Large APKs</a> •
  <a href="#vps-deployment">Deployment</a> •
  <a href="#security-and-privacy">Security</a>
</p>

</div>

---

## Overview

**DroidScan** is a security-focused Telegram bot that inspects Android application packages (`.apk`) against 70+ antivirus engines using VirusTotal API v3.

### How a Scan Works

1. An authorized user sends an `.apk` document to the Telegram bot (or replies `/scan` to an earlier APK).
2. The bot verifies sender authorization (`AUTHORIZED_IDS`) and file size before downloading.
3. The file is streamed into an isolated temporary directory (`0700`) and structurally validated as a ZIP containing `AndroidManifest.xml`.
4. A streaming SHA-256 digest is computed locally.
5. The bot checks its TTL cache and queries VirusTotal (`GET /api/v3/files/{sha256}`) for an existing report.
6. If no fresh report exists and `ALLOW_UPLOADS=true`, the APK is stream-uploaded to VirusTotal (using `/api/v3/files` for ≤ 32 MB or `/api/v3/files/upload_url` for > 32 MB).
7. Analysis progress is polled until completion, and a verdict (`CLEAN`, `SUSPICIOUS`, `MALICIOUS`, or `FAILED`) is delivered in Telegram.
8. If `NVIDIA_API_KEY` is configured, an optional NVIDIA NIM model appends a supplementary plain-language risk summary.

> **Important:** Uploaded APK files are **never executed** or extracted. The optional AI summary only receives scan metadata (filename, verdict, engine counts, detection names) and **cannot determine or override** the VirusTotal verdict.

---

## Features

| Category | Capabilities |
|---|---|
| **Scanning** | • Automatic `.apk` detection by extension and Android MIME type<br>• Streaming SHA-256 hashing without loading files into RAM<br>• Non-extracting ZIP / `AndroidManifest.xml` structural validation<br>• Existing VirusTotal report lookup with configurable reuse window<br>• Automatic analysis polling with live-edited Telegram progress<br>• Force fresh re-analysis via `/scan` reply<br>• In-flight deduplication and TTL caching for duplicate files |
| **Reporting** | • Clear verdict classification (`CLEAN`, `SUSPICIOUS`, `MALICIOUS`, `FAILED`)<br>• Engine breakdown (malicious, suspicious, harmless, undetected, timeout/other)<br>• Detection rate percentage, file size, SHA-256, and completion timestamp<br>• Direct VirusTotal report link (`virustotal.com/gui/file/<sha256>`)<br>• Safe HTML formatting and automatic 4096-char message splitting<br>• Optional NVIDIA NIM AI risk summary as a follow-up message |
| **Reliability** | • Bounded scan concurrency (`MAX_CONCURRENT_SCANS`) and queue (`SCAN_QUEUE_LIMIT`)<br>• Exponential backoff with jitter and `Retry-After` support on 429/5xx<br>• Configurable download, request, upload, and polling timeouts<br>• Automatic per-scan temp directory cleanup (`finally`, startup sweep, shutdown)<br>• Graceful `SIGINT`/`SIGTERM` shutdown and uncaught-error logging<br>• Failure-safe verdicts (timeouts, quota errors, and 0-engine results report `FAILED`) |
| **Security** | • Strict `AUTHORIZED_IDS` user/chat allowlist checked before any download<br>• Zero APK execution and zero archive extraction<br>• Fixed internal temp filename (`payload.apk`) — user filenames never touch disk<br>• Forged ZIP central-directory OOM protection (`16 MB` cap)<br>• Automatic `[REDACTED]` scrubbing of tokens and API keys from JSON logs<br>• Hash-lookup-only mode (`ALLOW_UPLOADS=false`) for confidential APKs |

---

## Architecture

```text
Telegram User
      │
      ▼
Telegram Bot API  (Hosted api.telegram.org ≤ 20 MB  │  Self-Hosted TELEGRAM_API_BASE > 20 MB)
      │
      ▼
bot.ts (grammY)  ──►  Command / Document Router + Flood-Wait Middleware + Concurrency Semaphore
      │
      ▼
pipeline.ts  ──►  1. Authorization Check (AUTHORIZED_IDS) + Pre-Download Size Check
      │
      ▼
telegram.ts  ──►  2. Stream Download (HTTP or --local file copy) with Mid-Stream Size Cap
      │
      ▼
apk.ts       ──►  3. ZIP + AndroidManifest.xml Validation (no extraction) + Streaming SHA-256
      │
      ▼
virustotal.ts ──► 4. Cache / Existing Report Lookup (GET /api/v3/files/{sha256})
      │
      ├── Existing Fresh Report ─────────────────────────────┐
      │                                                      │
      └── Unknown / Stale (when ALLOW_UPLOADS=true)          │
                │                                            │
                ├── ≤ 32 MB: POST /api/v3/files              │
                └── > 32 MB: GET /api/v3/files/upload_url    │
                             ──► Stream POST <upload_url>    │
                │                                            │
                ▼                                            │
          Poll GET /api/v3/analyses/{id}                     │
                │                                            │
                ▼                                            ▼
          classify.ts  ──►  Verdict (CLEAN / SUSPICIOUS / MALICIOUS / FAILED)
                │
                ▼
          report.ts    ──►  Telegram Final Report (HTML, live-edited)
                │
                ▼ (optional, non-blocking)
          ai.ts        ──►  NVIDIA NIM Risk Summary
```

---

## Installation and Quick Start

### Requirements

- **Node.js ≥ 20.15** (tested on Node 20 and 22)
- **Telegram Bot Token** from [@BotFather](https://t.me/BotFather)
- **VirusTotal API Key** from [virustotal.com](https://www.virustotal.com/gui/my-apikey)
- **Authorized Telegram ID** (user ID or group chat ID — use `/id` after starting the bot)
- *Optional:* **NVIDIA NIM API Key** from [build.nvidia.com](https://build.nvidia.com) for AI summaries

### Setup

```bash
git clone https://github.com/ayusharyaneth/DroidScan.git droidscan-bot
cd droidscan-bot
npm ci
cp .env.example .env
```

Edit `.env` with your credentials and lock down permissions on Linux/macOS:

```bash
chmod 600 .env
```

### Commands

```bash
npm start          # Start the bot (tsx src/main.ts)
npm run dev        # Start in watch mode for development
npm run typecheck  # Run TypeScript type checking (tsc --noEmit)
npm test           # Run the offline test suite (vitest run)
```

---

## Telegram Command Center

| Command | Usage | Description |
|---|---|---|
| *(Send `.apk`)* | Direct upload or forward | Automatically validates, hashes, and scans any `.apk` document |
| `/scan` | Reply to an APK message | Forces a fresh VirusTotal upload/analysis, bypassing cache and existing reports |
| `/id` | Direct message or group | Displays your Telegram User ID and Chat ID for `AUTHORIZED_IDS` setup |
| `/help` | Direct message or group | Shows usage instructions and the bot's active file-size limit |
| `/start` | Direct message | Displays onboarding instructions |

> **Authorization:** Only users or chats listed in `AUTHORIZED_IDS` can trigger scans (including `/scan`). Unknown senders are rejected before any file is downloaded.

---

## Configuration

All configuration is loaded from environment variables or `.env` (real environment variables take precedence). See [docs/configuration.md](docs/configuration.md) for full details.

<details>
<summary><b>View all environment variables by category</b></summary>

### 1. Telegram Configuration
| Variable | Default | Description |
|---|---|---|
| `TELEGRAM_BOT_TOKEN` | *(required)* | Bot token from `@BotFather` (`<id>:<token>`) |
| `AUTHORIZED_IDS` | *(required)* | Comma-separated Telegram user IDs and/or negative group chat IDs |
| `TELEGRAM_API_BASE` | `https://api.telegram.org` | Bot API endpoint; point to a self-hosted `telegram-bot-api` server for > 20 MB APKs |
| `TELEGRAM_LOCAL_FILE_ROOT` | *(unset)* | Optional absolute directory confining `--local` Bot API file reads |
| `TELEGRAM_DOWNLOAD_TIMEOUT_SECONDS` | `300` | Download timeout in seconds (`10`–`3600`) |
| `UNAUTHORIZED_REPLY` | `true` | Send denial notice to unauthorized senders (`false` = ignore silently) |

### 2. VirusTotal Configuration
| Variable | Default | Description |
|---|---|---|
| `VIRUSTOTAL_API_KEY` | *(required)* | VirusTotal API v3 key |
| `VT_API_BASE` | `https://www.virustotal.com` | VirusTotal API base URL |
| `VT_REUSE_MAX_AGE_HOURS` | `24` | Reuse existing VT reports newer than this (`0` = always reuse) |

### 3. File-Size & Upload Settings
| Variable | Default | Description |
|---|---|---|
| `MAX_APK_BYTES` | `20971520` (hosted) / `104857600` (self-hosted) | Maximum APK size in bytes (`1024`–`681574400`) |
| `ALLOW_UPLOADS` | `true` | Upload unknown APKs to VT (`false` = hash-lookup-only mode) |

### 4. Scan Polling & Retry Settings
| Variable | Default | Description |
|---|---|---|
| `VT_POLL_INTERVAL_SECONDS` | `20` | Seconds between analysis status polls (`5`–`3600`) |
| `VT_POLL_TIMEOUT_SECONDS` | `300` | Maximum wait for analysis completion (`30`–`7200`) |
| `VT_MAX_RETRIES` | `3` | Retry count for transient 429/5xx/network errors (`0`–`10`) |
| `VT_REQUEST_TIMEOUT_SECONDS` | `30` | Timeout for VT metadata requests (`5`–`300`) |
| `VT_UPLOAD_TIMEOUT_SECONDS` | `300` | Timeout for VT file uploads (`10`–`3600`) |
| `VT_MAX_RETRY_AFTER_MS` | `60000` | Maximum `Retry-After` wait honored before failing (`1000`–`3600000`) |

### 5. Queue & Concurrency
| Variable | Default | Description |
|---|---|---|
| `MAX_CONCURRENT_SCANS` | `2` | Maximum parallel scans (`1`–`10`) |
| `SCAN_QUEUE_LIMIT` | `5` | Maximum queued scans before returning a busy notice (`0`–`50`) |
| `CACHE_TTL_MINUTES` | `30` | In-memory result cache TTL in minutes (`0` = disabled) |

### 6. Verdict Thresholds
| Variable | Default | Description |
|---|---|---|
| `MALICIOUS_THRESHOLD` | `3` | Malicious engine count required for `MALICIOUS` (`1`–`100`) |
| `SUSPICIOUS_THRESHOLD` | `1` | Suspicious engine count required for `SUSPICIOUS` (`1`–`100`) |

### 7. NVIDIA NIM Integration (Optional)
| Variable | Default | Description |
|---|---|---|
| `NVIDIA_API_KEY` | *(unset)* | Optional key from `build.nvidia.com` (`NIM_API_KEY` also accepted) |
| `NIM_API_BASE` | `https://integrate.api.nvidia.com/v1` | OpenAI-compatible NIM endpoint |
| `NIM_MODEL` | `z-ai/glm-5.3` | Model identifier on NVIDIA NIM |
| `NIM_TIMEOUT_SECONDS` | `30` | Request timeout in seconds (`5`–`120`) |
| `NIM_SUMMARY_MAX_CHARS` | `600` | Maximum characters displayed for AI summary (`100`–`2000`) |

### 8. Logging
| Variable | Default | Description |
|---|---|---|
| `LOG_LEVEL` | `info` | Structured JSON log level: `debug`, `info`, `warn`, or `error` |

</details>

### Example `.env`

```dotenv
TELEGRAM_BOT_TOKEN=123456789:AA-example-bot-token-replace-me
VIRUSTOTAL_API_KEY=your-virustotal-api-key
AUTHORIZED_IDS=123456789

# Optional: enable > 20 MB APKs via a self-hosted telegram-bot-api server
# TELEGRAM_API_BASE=http://127.0.0.1:8081
# MAX_APK_BYTES=104857600

# Optional: AI risk summary
# NVIDIA_API_KEY=nvapi-your-key
```

---

## Large APK Support (> 20 MB)

Telegram's hosted Bot API (`https://api.telegram.org`) enforces a hard **20 MB** download limit on `getFile`. Simultaneously, VirusTotal's standard `POST /api/v3/files` endpoint enforces a **32 MB** upload limit.

This bot solves both independently:

1. **Telegram Ingestion (`TELEGRAM_API_BASE`)**:
   - **Hosted mode (default):** `MAX_APK_BYTES` defaults to **20 MB**. Any APK > 20 MB is rejected before download with guidance on configuring `TELEGRAM_API_BASE`.
   - **Self-hosted mode:** Point `TELEGRAM_API_BASE` to your own [`telegram-bot-api`](https://github.com/tdlib/telegram-bot-api) server (HTTP or `--local` mode). `MAX_APK_BYTES` automatically defaults to **100 MB** and can be configured up to **650 MB**.
2. **VirusTotal Upload (`virustotal.ts`)**:
   - Files **≤ 32 MB** stream directly to `POST /api/v3/files`.
   - Files **> 32 MB (up to 650 MB)** automatically request a one-time session URL from `GET /api/v3/files/upload_url` and stream the multipart payload there without buffering the file in RAM.
3. **Prerequisites & Account Limits**:
   - Requires a self-hosted `telegram-bot-api` instance (with `TELEGRAM_API_ID` and `TELEGRAM_API_HASH` from [my.telegram.org](https://my.telegram.org)).
   - Actual upload acceptance up to 650 MB depends on your VirusTotal API plan and quota.
   - Ensure VPS disk space ≥ `MAX_CONCURRENT_SCANS × MAX_APK_BYTES × 2`.

---

## Illustrative Report Example

> **Note:** The output below is an **illustrative example** using synthetic data to show Telegram message formatting, not a real scan.

```text
✅ CLEAN — 0/80 engines flagged (0.0%)

📦 example.apk · 42.5 MB
🔐 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
🧪 🚨 0 · ⚠️ 0 · ✅ 68 · 🔎 12 · ⏸ 0
🕒 30 Nov 2026, 16:45 UTC · 94s

🔗 VirusTotal report
Fresh analysis · uploaded by this scan
```

When `NVIDIA_API_KEY` is configured, a separate follow-up message is sent:

```text
🤖 AI analysis (z-ai/glm-5.3):
No antivirus engines flagged example.apk in this illustrative VirusTotal scan (0/80 detections). While this indicates no known signatures matched, a clean result is not a guarantee that the application is safe.
```

---

## Project Structure

<details>
<summary><b>View repository layout</b></summary>

```text
droidscan-bot/
├── .github/
│   └── workflows/
│       └── ci.yml               # GitHub Actions CI (Node 20 & 22: typecheck, test, audit)
├── docs/
│   ├── architecture.md          # Pipeline lifecycle, module map, design decisions
│   ├── configuration.md         # Complete environment variable reference
│   ├── deployment.md            # Ubuntu VPS + systemd + self-hosted Bot API guide
│   ├── security.md              # Threat model, secret redaction, VT privacy policy
│   └── testing.md               # Offline test suite breakdown
├── src/
│   ├── ai.ts                    # Optional NVIDIA NIM client and prompt-hardened builder
│   ├── apk.ts                   # APK detection, non-extracting ZIP validation, SHA-256
│   ├── bot.ts                   # grammY bot setup, commands, flood-wait middleware
│   ├── classify.ts              # Verdict thresholds (zero-engine results => FAILED)
│   ├── config.ts                # .env loader, URL/integer validation, size limit rules
│   ├── logger.ts                # Structured JSON logger with secret redaction
│   ├── main.ts                  # Entrypoint, startup sweep, graceful shutdown
│   ├── pipeline.ts              # Scan orchestrator, TTL cache, in-flight deduplication
│   ├── report.ts                # HTML report formatter and 4096-char splitter
│   ├── telegram.ts              # Live-editing reporter & streaming/local downloader
│   ├── tempfiles.ts             # Isolated mkdtemp directories and cleanup
│   ├── util.ts                  # Concurrency Semaphore, byte formatting, HTML escaping
│   └── virustotal.ts            # VT API v3 client (standard + >32 MB upload_url streaming)
├── tests/
│   ├── fixtures/dummy.txt       # Synthetic upload test fixture
│   ├── helpers/zip.ts           # Synthetic in-memory APK/ZIP builder
│   ├── ai.test.ts               # NVIDIA NIM client tests
│   ├── apk.test.ts              # ZIP/APK validation & EOCD OOM protection tests
│   ├── bot-commands.test.ts     # Command menu registration tests
│   ├── classify.test.ts         # Verdict classification tests
│   ├── config.test.ts           # Config parsing and validation tests
│   ├── logger.test.ts           # Secret redaction tests
│   ├── pipeline.test.ts         # End-to-end pipeline, large APK & failure tests
│   ├── report.test.ts           # Report formatting and message splitting tests
│   ├── telegram.test.ts         # Downloader (hosted, self-hosted, --local) & reporter tests
│   ├── util.test.ts             # Utility and Semaphore tests
│   └── virustotal.test.ts       # VT client, streaming upload & large upload_url tests
├── .env.example                 # Documented environment template
├── .gitignore
├── LICENSE                      # MIT License
├── package.json
├── package-lock.json
└── tsconfig.json
```

</details>

---

## Documentation and Resources

| Document | Description |
|---|---|
| [Architecture](docs/architecture.md) | Scan pipeline, module responsibilities, and design decisions |
| [Configuration](docs/configuration.md) | Full environment variable reference, defaults, and precedence rules |
| [Deployment](docs/deployment.md) | Ubuntu 22.04/24.04 VPS setup, `systemd`, self-hosted Bot API, and updates |
| [Security & Privacy](docs/security.md) | Threat model, secret handling, ZIP protections, and VirusTotal upload policy |
| [Testing](docs/testing.md) | Offline Vitest suite overview and verification commands |

---

## VPS Deployment

The bot runs reliably on a small Ubuntu 22.04/24.04 VPS (1 vCPU, 1 GB RAM) using `systemd`:

1. Install Node.js ≥ 20.15 and clone the repository into `/opt/droidscan-bot`.
2. Run `npm ci` and create `/opt/droidscan-bot/.env` (`chmod 600`).
3. Create a dedicated `droidscan` system user and register the `droidscan-bot.service` unit.
4. *(Optional, for > 20 MB APKs)* Run `telegram-bot-api` in Docker bound to `127.0.0.1:8081` and set `TELEGRAM_API_BASE=http://127.0.0.1:8081`.
5. Manage logs and restarts with:

```bash
sudo systemctl status droidscan-bot
sudo journalctl -u droidscan-bot -f
sudo systemctl restart droidscan-bot
```

See the complete step-by-step walkthrough in **[docs/deployment.md](docs/deployment.md)**.

---

## Security and Privacy

- **No execution:** APKs are only read as byte streams for ZIP central-directory inspection and SHA-256 hashing.
- **VirusTotal upload visibility:** Uploading a file to VirusTotal makes it publicly accessible to VirusTotal subscribers. Set `ALLOW_UPLOADS=false` to restrict the bot to hash-only lookups for confidential APKs.
- **Access control:** `AUTHORIZED_IDS` gates all scan requests before any file is downloaded.
- **Secret protection:** Tokens and API keys live in `.env` / environment variables and are redacted (`[REDACTED]`) if they ever appear in structured logs.
- **AI data scope:** Only scan metadata (filename, verdict, engine stats, detection labels) is sent to NVIDIA NIM — never the APK binary.

Full threat model in **[docs/security.md](docs/security.md)**.

---

## Testing and Quality

The test suite runs completely offline using mock HTTP handlers and synthetic ZIP/APK fixtures:

```bash
npm run typecheck   # TypeScript strict check (tsc --noEmit)
npm test            # 124 tests across 11 Vitest suites
```

CI runs `npm ci`, `npm run typecheck`, `npm test`, and `npm audit --audit-level=high --omit=dev` on **Node.js 20 and 22**. See [docs/testing.md](docs/testing.md) for coverage details.

---

## Limitations and Important Notes

- **Hosted Bot API cap:** Telegram's standard `api.telegram.org` caps bot downloads at **20 MB**. Larger APKs require a self-hosted `telegram-bot-api` server (`TELEGRAM_API_BASE`).
- **VirusTotal limits:** VirusTotal API v3 caps uploads at **650 MB** (subject to your API plan). Free-tier keys are limited to **4 requests/min** and **500 uploads/day**.
- **Public uploads:** Unless `ALLOW_UPLOADS=false` is set, unknown APKs are uploaded to VirusTotal and become public.
- **Network dependency:** Outbound HTTPS access to Telegram and VirusTotal (and NVIDIA NIM if enabled) is required.
- **Verdict scope:** A `CLEAN` verdict means no queried antivirus engine flagged the file at scan time — it is not an absolute guarantee of safety.

---

## Contributing and License

Contributions are welcome:

- **Bug reports & feature requests:** Open a GitHub issue with reproduction steps or use-case details.
- **Pull requests:** Keep `npm run typecheck` and `npm test` passing, add tests for new behavior, and avoid introducing unnecessary dependencies.
- **Security:** Never commit `.env` files, API keys, tokens, or real malware samples.

Released under the **[MIT License](LICENSE)**.

---

<div align="center">

**DroidScan**  
Maintained by [@ayusharyaneth](https://github.com/ayusharyaneth) · [Repository](https://github.com/ayusharyaneth/DroidScan) · [MIT License](LICENSE)

*Automated static threat triage for Android packages in Telegram.*

</div>
