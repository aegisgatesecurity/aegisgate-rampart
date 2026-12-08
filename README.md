<div align="center">

# 🛡️ AegisGate Rampart

**Local firewall for AI coding tools — intercept, detect, block.**

*A free local proxy that sits between your editor and the AI model, catching secrets and sensitive data before they leave your machine.*

HTTPS MITM proxy · 630 regex patterns · Monitor & Block modes · Zero telemetry by default · 27 AI endpoints · Lens signal correlation

[![GitHub stars](https://img.shields.io/github/stars/aegisgatesecurity/aegisgate-rampart?style=flat&logo=github&label=Star&color=FFD700&labelColor=181717&logoColor=FFD700)](https://github.com/aegisgatesecurity/aegisgate-rampart)
**Found AegisGate useful? [Star the repo](https://github.com/aegisgatesecurity/aegisgate-rampart) ⭐ — it helps other teams discover AI security tooling.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Version](https://img.shields.io/badge/version-v0.11.3-brightgreen.svg)](https://github.com/aegisgatesecurity/aegisgate-rampart/releases/tag/v0.11.3)
[![CI](https://github.com/aegisgatesecurity/aegisgate-rampart/actions/workflows/ci.yml/badge.svg)](https://github.com/aegisgatesecurity/aegisgate-rampart/actions/workflows/ci.yml)
[![Coverage](https://img.shields.io/badge/coverage-95.0%25%20mean%20%7C%20all%20%E2%89%A590%25-brightgreen.svg)](#test-coverage)
[![Security](https://github.com/aegisgatesecurity/aegisgate-rampart/actions/workflows/security.yml/badge.svg)](https://github.com/aegisgatesecurity/aegisgate-rampart/actions/workflows/security.yml)
[![Tests](https://img.shields.io/badge/tests-138%20files%20%7C%201%2C917%20funcs%20%7C%2030%20pkgs-blue.svg)](#test-coverage)
[![Load Tests](https://img.shields.io/badge/load%20tests-7%20k6%20scenarios-success.svg)](#load-testing)
[![Endpoints](https://img.shields.io/badge/endpoints-27%20AI%20APIs-9cf.svg)](#27-target-endpoints)
[![Patent Pending](https://img.shields.io/badge/IP-Patent_Pending-8B5CF6?logo=uspto)](https://github.com/aegisgatesecurity/aegisgate-rampart#ip-notice)
[![Published Research](https://img.shields.io/badge/Research-SSRN_Published-003399?logo=elsevier)](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7652138)
[![Security Policy](https://img.shields.io/badge/security-RFC%209116-blue.svg)](./SECURITY.md)
[![AegisGate Security on AI Lounge](https://lounge.ai/api/badge/jcolvin1056)](https://lounge.ai/@jcolvin1056)

[Quick Start](#quick-start) · [Operating Modes](#operating-modes) · [Detection](#detection-capabilities) · [IDE Integration](#ide-coverage) · [Privacy](#privacy-12-non-negotiables) · [Releases](https://github.com/aegisgatesecurity/aegisgate-rampart/releases)

</div>

> **We follow [GitHub's recommended security practices](https://securitylab.github.com/resources/five-easy-steps-to-secure-your-open-source-project/) for open source projects.** CodeQL scanning · Secret scanning with push protection · Dependabot alerts & security updates · Protected branches · RFC 9116 security policy · [Report a vulnerability →](./SECURITY.md)

> **ML detection was withdrawn org-wide on 2026-11-23** ([docs/ML-WITHDRAWN.md](docs/ML-WITHDRAWN.md)). Rampart is deterministic-only: 630 named regex patterns, no model in the loop.

---

> **🧩 Using AI without enterprise protections?** [AegisGate Lens](https://github.com/aegisgatesecurity/aegisgate-lens) is our free browser extension that brings detection patterns to everyday AI conversations — for the 95% of users who don't have a security gateway. [Install Lens →](https://github.com/aegisgatesecurity/aegisgate-lens)

> **🏢 Securing an organization, not just one dev box?** [AegisGate Platform](https://github.com/aegisgatesecurity/aegisgate-platform) is our enterprise AI security gateway — HTTP, MCP, A2A, and ACP traffic, 630 unified detection patterns (Platform canonical 573), 31 compliance frameworks, and SIEM export. [Explore Platform →](https://github.com/aegisgatesecurity/aegisgate-platform)

---

## What is Rampart?

Rampart is a **local security tool for developers** who use AI coding assistants like GitHub Copilot, Cursor, or local LLMs (Ollama, LM Studio). It sits between your editor and the AI model, scanning everything you send — and everything the AI sends back — for sensitive data and security risks.

Think of it as a firewall for AI coding tools. It catches the moment you're about to send a database password to Copilot, or when the AI generates code that contains an API key, and stops it before it's too late.

- **In-transit interception.** Unlike Lens (browser-level) or Platform (gateway-level), Rampart operates at the network proxy layer — it sees every request and response.
- **630 regex patterns.** Full parity with the AegisGate Platform scanner — the same pattern set, enforced by a cross-repo parity gate.
- **Monitor or Block.** Log-only mode for visibility. Block mode for enforcement with configurable thresholds and categories.
- **Zero telemetry by default.** Air-gap mode when `--platform-url` is not set. No network calls. All detection is local.
- **IOC pull (optional).** Fetch indicators of compromise from Platform's telemetry endpoint with ETag caching. Air-gap compatible — no-op when `--platform-url` is not set.
- **Lens signal correlation (optional).** Receives threat signals from the Lens browser extension via the Lens→Rampart bridge for cross-layer correlation.
- **Free. Forever.** Apache 2.0, single binary, no external dependencies.

## Verified Claims

Every headline number below is anchored to the code or a tagged release:

| Claim | Where the receipt lives |
|-------|------------------------|
| **v0.11.3** | [Tagged release](https://github.com/aegisgatesecurity/aegisgate-rampart/releases/tag/v0.11.3); `internal/version/version.go` |
| **630 regex patterns** — full parity with Platform and Scanner | `internal/detectors/` (23 pattern files); parity test in `internal/detectors/parity_test.go` |
| **138 test files · 32 packages · 1,917 test functions** | `go test ./... -race` — all passing |
| **90% per-package coverage hard floor — no exemptions** | `scripts/check-package-coverage.sh` (wired into CI): every one of the 30 packages with statements is ≥90%; mean 95.0% |
| **7 k6 load scenarios, 0.0000% crash rate** | `tests/load/k6/` — 7 scenario files, run-all harness |
| **27 AI API endpoints across 10 providers** | `pkg/config/config.go` — 27 domain entries |
| **Deterministic detection only** | ML withdrawn 2026-11-23 — no model ships in the binary |

## Do I need Rampart?

**If you use AI chat in a browser (ChatGPT, Claude, etc.):** You need [Lens](https://github.com/aegisgatesecurity/aegisgate-lens) — it's a free browser extension that protects you in the browser. Rampart is not for this use case.

**If you use AI coding tools (Copilot, Cursor, local LLMs, API calls):** You need Rampart. It protects the places Lens can't reach — your IDE, your terminal, your API calls.

| Your setup | What to use |
|-----------|-------------|
| ChatGPT or Claude in a browser | [Lens](https://github.com/aegisgatesecurity/aegisgate-lens) (free browser extension) |
| GitHub Copilot in VS Code | **Rampart** (IDE plugin) |
| Cursor AI editor | **Rampart** (IDE plugin) |
| Local LLMs (Ollama, LM Studio) | **Rampart** (local proxy) |
| API calls to OpenAI/Anthropic from your code | **Rampart** (local proxy) |
| Both browser chat AND coding tools | **Lens + Rampart** (both are free) |

## What does it catch?

| Risk | Examples |
|------|----------|
| **Secrets** | API keys (AWS, GitHub, OpenAI, Stripe), database passwords, SSH private keys, JWT tokens, OAuth tokens |
| **Personal info (PII)** | SSN, email, phone, credit card, passport, bank routing numbers |
| **Prompt injection** | Adversarial prompts designed to make the AI ignore safety rules, leak system prompts, or execute unauthorized actions |
| **Compliance violations** | Text that violates HIPAA, GDPR, PCI-DSS, EU AI Act |
| **Malicious code (XSS)** | Script injection, event handlers, encoded payloads, SVG vectors |
| **Response risks** | PII leaked in AI responses, hallucinated secrets, injected content in model output |

## Quick Start

### Option 1: Install the IDE plugin (recommended)

**VS Code / Cursor:**
1. Open the Extensions panel (`Ctrl+Shift+X` / `Cmd+Shift+X`)
2. Search for "AegisGate Rampart"
3. Click Install, then Reload
4. Detection runs automatically as you type — results appear as inline warnings

**JetBrains (IntelliJ, PyCharm, WebStorm, etc.):**
1. Open Settings → Plugins → Marketplace
2. Search for "AegisGate Rampart"
3. Click Install, then Restart
4. Detection results appear in the Problems tool window

**Neovim / any LSP editor:**
```bash
# Download the Rampart LSP binary
curl -L https://github.com/aegisgatesecurity/aegisgate-rampart/releases/latest/download/rampart-lsp-linux-amd64 -o /usr/local/bin/rampart-lsp
chmod +x /usr/local/bin/rampart-lsp

# Add to your LSP config (Neovim example)
# lspconfig.rampart_lsp.setup({})
```

### Option 2: Run as a local proxy

```bash
# Build
CGO_ENABLED=0 go build -o bin/rampart ./cmd/rampart

# Monitor mode (default) — log only
./bin/rampart

# Block mode — actively block PII, secrets, XSS
./bin/rampart --block

# Install CA cert (required for HTTPS interception)
./bin/rampart --trust

# Custom port + block mode + rate limiting
./bin/rampart --port 9090 --block --rate-limit=10000
```

### Option 3: Docker

```bash
docker run -d \
  -p 8080:8080 \
  ghcr.io/aegisgatesecurity/aegisgate-rampart:v0.11.3
```

<details>
<summary><strong>⚙️ Additional CLI Options</strong></summary>

```bash
rampart                              # Monitor mode (default)
rampart --block                      # Block mode (actively block threats)
rampart --mode=monitor               # Explicit monitor mode
rampart --mode=block                 # Explicit block mode
rampart --port 9090                  # Custom port (default: 8080)
rampart --bind 127.0.0.1             # Bind address
rampart --rate-limit 10000           # Rate limit (requests/second)
rampart --trust                      # Install CA cert into OS trust store
rampart --autostart                  # Configure auto-start on boot
rampart --no-autostart               # Remove auto-start
rampart --status                     # Show daemon PID, trust, autostart status
rampart --daemon                     # Daemon mode (tray + notifications)
rampart --platform-url URL           # Opt-in Platform telemetry / IOC pull
rampart --platform-api-key KEY       # API key for Platform authentication
rampart --audit-key-passphrase PASS  # Encrypt audit logs (ChaCha20-Poly1305)
rampart generate-passphrase          # Generate a secure passphrase
rampart decrypt-audit ...            # Decrypt an encrypted audit log
rampart --anonymized-metrics         # Opt-in privacy-preserving telemetry
rampart version                      # Print version
rampart -v                           # Verbose output
```

</details>

## What It Does

```
Your Machine                                          AI APIs
┌─────────────────────────────────────────────────────────────────┐
│  Claude Desktop ─┐                                              │
│  ChatGPT App ────┤     ┌──────────────────────┐               │
│  VS Code + Ext ──┼────▶│      RAMPART         │──────▶  api.openai.com
│  CLI (curl) ─────┤     │    :8080 proxy        │──────▶  api.anthropic.com
│  Docker ─────────┘     │                       │──────▶  api.deepseek.com
│                        │ 630 regex patterns    │──────▶  ...24 more
│                        │ deterministic detect    │
│                        │ PII / Secrets /       │
│                        │ XSS / Compliance      │
│                        │                       │
│                        │  ┌── MONITOR ──┐      │
│                        │  │  Log + Alert │      │
│                        │  └─────────────┘      │
│                        │  ┌── BLOCK ────┐      │
│                        │  │  403 + JSON  │      │
│                        │  └─────────────┘      │
│                        └──────────────────────┘
│                              │
│                        ┌─────▼─────┐
│                        │ Audit Log 📄│
│                        │ Platform 📡 │  (opt-in)
│                        └───────────┘
└─────────────────────────────────────────────────────────────────┘
```

## Operating Modes

| Mode | Flag | Behavior | Use Case |
|------|------|----------|----------|
| **Monitor** | _(default)_ | Log & alert, allow all traffic | Developer visibility |
| **Block** | `--block` | Log, alert, **actively block threats** | Security enforcement |

When a request is blocked, Rampart returns a structured JSON response:

```json
{
  "direction": "request",
  "host": "api.openai.com",
  "path": "/v1/chat/completions",
  "blocked": true,
  "reason": "pii: ssn detected in response",
  "severity": "critical",
  "message": "Request blocked by AegisGate Rampart",
  "results": [
    {"category": "pii", "severity": "critical", "rule": "pii_ssn", "text": "123-45-6789"}
  ]
}
```

<details>
<summary><strong>⚙️ Block Mode Configuration</strong></summary>

```json
{
  "mode": "block",
  "block": {
    "threshold": "high",
    "categories": [],
    "status_code": 403,
    "include_detections": true,
    "message": "Request blocked by AegisGate Rampart",
    "block_response": "both"
  }
}
```

| Field | Default | Description |
|-------|---------|-------------|
| `threshold` | `"high"` | Minimum severity to block: `"low"`, `"medium"`, `"high"`, `"critical"` |
| `categories` | `[]` (all) | Categories to block: `"pii"`, `"secrets"`, `"xss"`, `"toxicity"`, `"compliance"` |
| `status_code` | `403` | HTTP status code for blocked responses |
| `include_detections` | `true` | Include detection details in block response |
| `message` | `"Request blocked by AegisGate Rampart"` | Custom block message |
| `block_response` | `"both"` | Block direction: `"request"`, `"response"`, or `"both"` |

</details>

## Detection Capabilities

Rampart scans every request and response body with **630 regex patterns** — the same pattern set as AegisGate Platform and AegisGate Scanner, enforced by a cross-repo parity gate. Patterns live in `internal/detectors/` (one file per family):

| Family | Source file | Detects |
|--------|-------------|---------|
| Secrets | `secrets.go` | AWS keys, GitHub tokens, OAuth, JWT, database URLs |
| PII (US Core / US Extended / Financial / International) | `pii_*.go` | SSN, email, phone, DOB, credit card (Luhn-validated), driver license, passport, national IDs |
| XSS | `xss.go`, `xss_request.go` | Script injection, event handlers, data URIs |
| Compliance | `compliance.go`, `atlas_patterns.go` | GDPR, HIPAA, PCI-DSS, SOX, OWASP, MITRE ATLAS, EU AI Act |
| Prompt injection | `prompt_injection_request.go`, `injection.go` | Instruction override, role-play escalation, delimiter injection |
| RAG attacks / prompt leakage / gap patterns | `rag_patterns.go`, `prompt_leakage_patterns.go`, `gap_patterns.go` | Vector-store injection, retrieval bypass, system-prompt leakage |
| Dangerous functions | `dangerous_functions.go` | `eval()`, `exec()`, `child_process`, `subprocess(shell=True)` |
| Data exfiltration | `data_exfil.go` | External transfer, DNS exfil, cloud upload |
| Malware / social engineering / context manipulation | `malware.go`, `social_engineering.go`, `context_manipulation.go` | Ransomware payloads, phishing templates, token smuggling |
| Path traversal / agent poisoning / evasion | `path_traversal.go`, `agent_poisoning.go`, `evasion.go` | `../` chains, tool poisoning, base64/leet/zero-width obfuscation |
| OT/ICS protocols | `ot_protocols.go` | Modbus, DNP3, OPC-UA |

**FP suppression is deterministic and inspectable:**

- **6 pattern-specific benign-content filters** (`internal/detectors/fp_filters.go`) — Twilio doc keys, benign SQL comments, code credentials, placeholders, and similar known-benign matches are skipped.
- **Normalization pass** (`internal/detectors/normalize.go`) — text is normalized (l33t, homoglyph, unicode, sliding-window ROT13) and each generated variant is scanned, so encoded or obfuscated payloads still match.
- **Post-match Luhn and context checks** reject 4-4-4 placeholders and ID-label false positives.

## IDE Coverage

| Editor | Plugin | Type | Status |
|--------|--------|------|--------|
| **JetBrains** (IntelliJ, PyCharm, etc.) | [aegisgate-rampart-jetbrains](https://github.com/aegisgatesecurity/aegisgate-rampart-jetbrains) | Native plugin | ✅ published (talks to a Rampart core v0.11.3 proxy) |
| **VS Code** | [aegisgate-rampart-ext](https://github.com/aegisgatesecurity/aegisgate-rampart-ext) | Extension | ✅ published (talks to a Rampart core v0.11.3 proxy) |
| **Any editor** | LSP server (`rampart-lsp`) | Language Server Protocol | ✅ built from Rampart core |

## Platform Support

| Platform | Config Directory | Auto-Start | Notifications | CA Trust | System Tray |
|----------|-----------------|-------------|-------------|----------|-------------|
| **Linux** | `~/.config/aegisgate-rampart/` | systemd | notify-send | update-ca-certificates | fyne/systray (CGO) |
| **macOS** | `~/Library/Application Support/aegisgate-rampart/` | launchd | osascript | security add-trusted-cert | fyne/systray (CGO) |
| **Windows** | `%AppData%\AegisGate Rampart\` | Registry Run key | beeep (Win32 toast) | certutil -addstore | fyne/systray |

**Build requirements**: Linux and Windows build with `CGO_ENABLED=0`. macOS requires `CGO_ENABLED=1` (systray uses Objective-C).

## API Endpoints (IDE Integration)

IDE extensions call these local endpoints:

| Method | Path | Purpose |
|--------|------|---------|
| `POST` | `/detect` | Scan text: `{"text": "..."}` → detection results |
| `GET` | `/stats` | Proxy statistics: requests, detections, blocked, **mode** |

### Example: Monitor Mode
```bash
curl -s -X POST http://localhost:8080/detect \
  -H "Content-Type: application/json" \
  -d '{"text": "My SSN is 123-45-6789"}'

# HTTP 200 — detection results, traffic still flows
{"total_detections": 3, "blocked": false, "results": [...]}
```

### Example: Block Mode
```bash
curl -s -X POST http://localhost:8080/detect \
  -H "Content-Type: application/json" \
  -d '{"text": "My SSN is 123-45-6789"}'

# HTTP 403 — request blocked
{"blocked": true, "reason": "pii: ssn detected in response",
 "severity": "critical", "results": [...]}
```

## Privacy (12 Non-Negotiables)

Rampart enforces the same 12 privacy rules as Lens and Platform:

1. No prompt text stored or sent
2. No URLs logged
3. No page content stored
4. No PII stored
5. No credentials stored
6. No fingerprinting
7. No cross-site tracking
8. No provider metadata collected
9. No keystroke logging
10. No mouse tracking
11. No session IDs stored
12. No IP addresses logged

**Air-gap mode**: When `--platform-url` is not set, Rampart makes zero network calls. All detection is local. When set, Rampart can optionally pull IOCs from Platform and receive Lens signal correlations — both are outbound, opt-in, and config-driven.

<details>
<summary><strong>🔐 Enhanced Privacy Features</strong></summary>

**Audit Log Encryption:**
- Encrypt audit logs at rest with **ChaCha20-Poly1305** authenticated encryption
- Key derived from passphrase via **PBKDF2-SHA256** (100K iterations)
- Key is **NEVER stored** — decryption requires original passphrase
- Protects against disk theft and forensic analysis

```bash
# Generate secure passphrase
rampart generate-passphrase

# Enable encrypted audit logging
rampart --audit-key-passphrase="your-passphrase"

# Decrypt logs later
rampart decrypt-audit --audit-key-passphrase="your-passphrase" audit.log.enc output.log
```

**Anonymized Metrics:**
- **Opt-in only** — disabled by default
- Domain hashed with **SHA-256** → 16 hex chars (cannot reverse)
- Timestamps rounded to hour (cannot correlate events)
- Only **false positives** sent (user-confirmed)
- No identifiers, no content, no PII

```bash
# Enable privacy-preserving telemetry
rampart --anonymized-metrics
```

See **[PRIVACY.md](PRIVACY.md)** for complete privacy documentation.

</details>

## Product Family

| Product | Surface | Approach | Detection | Block Mode |
|---------|---------|----------|-----------|-------------|
| **Lens** | Browser | DOM blocking (before send) | 329 regex | ✅ Block in browser |
| **Rampart** | Desktop, CLI, IDE | HTTPS proxy (in transit) | 630 regex | ✅ Block at proxy |
| **Platform** | Server | API gateway | 630 unified regex (Platform canonical 573) | ✅ Block at gateway |

**Lens blocks before send. Rampart blocks in transit. Platform blocks at the gateway.** Together = full-spectrum coverage.

## Test Coverage

| Metric | Value |
|--------|-------|
| Test files | 138 |
| Test functions | 1,917 |
| Packages with coverage gate | 30 (all ≥90%) |
| Mean per-package coverage | 95.0% |
| Minimum per-package coverage | 90.5% (internal/certificate) |
| Coverage gate | per-package 90% hard floor, no exemptions — `scripts/check-package-coverage.sh`, enforced in CI |
| Load test scenarios | 7 (k6) |
| Crash rate | 0.0000% |
| Peak concurrent users | 2,000+ |

<details>
<summary><strong>🧪 Load Testing Details</strong></summary>

**k6 suite:** 7 scenarios in `tests/load/k6/`, all runnable via `./run-all.sh`:

```bash
cd tests/load/k6

# Run individual tests
k6 run stress-test.js          # Baseline (100 VUs)
k6 run break-test.js            # Find ceiling (1,000 VUs)
k6 run crush-test.js            # Survival test (2,000 VUs)
k6 run malformed-input-test.js  # Adversarial input
k6 run connection-flood-test.js  # Connection storms
k6 run endurance-test.js        # 5-min sustained load
k6 run rate-limit-test.js       # Rate limiter verification

# Run all tests
./run-all.sh
```

| Test | Peak VUs | Requests | Crash Rate | Key Result |
|------|----------|----------|------------|------------|
| Stress | 100 | 21K | 0% | p95=210ms |
| Break | 1,000 | 56K | 0% | Survived 1K VUs |
| Crush | 2,000 | 465K | 0% | Survived 2K VUs |
| Malformed | 500 | 25K | 0% | No crash on garbage |
| Connection Flood | 500 | 506K | 0% | Connection storms OK |
| Endurance | 70 | 91K | 0% | 5-min stable |
| Rate Limit | 100 | 27K | 0% | 429s enforced |

</details>

## 27 Target Endpoints

Covers 27 AI API and web endpoints across 10 providers (defined in `pkg/config/config.go`):

| Provider | API Endpoints | Web Endpoints |
|----------|--------------|---------------|
| OpenAI/ChatGPT | api.openai.com | chat.openai.com, chatgpt.com |
| Anthropic/Claude | api.anthropic.com | claude.ai |
| Gemini | generativelanguage.googleapis.com | gemini.google.com |
| Copilot | api.copilot.microsoft.com | copilot.microsoft.com |
| Perplexity | api.perplexity.ai | perplexity.ai |
| Grok | api.x.ai | grok.com |
| Mistral | api.mistral.ai, codestral.mistral.ai | chat.mistral.ai |
| DeepSeek | api.deepseek.com | chat.deepseek.com |
| Duck.ai | api.duck.ai | duck.ai |
| Meta AI | — | meta.ai |

## Build & Test

```bash
# Build
CGO_ENABLED=0 go build -o bin/rampart ./cmd/rampart/

# Run all tests with race detector
go test ./... -race -count=1

# Run block mode tests
go test ./pkg/proxy/ -race -run "TestBlock|TestShouldBlock|TestMITMBlock" -v

# Run platform forwarder tests
go test ./internal/platformforward/ -race -v

# Lint
golangci-lint run ./...
```

<details>
<summary><strong>🏗️ Project Structure</strong></summary>

```
aegisgate-rampart/
├── cmd/
│   ├── rampart/           # CLI entry point + daemon lifecycle
│   └── rampart-lsp/       # LSP server for any-editor coverage
├── pkg/
│   ├── config/            # Configuration (block mode, 27 endpoints, 12 privacy rules)
│   ├── detector/          # Detection engine wiring
│   ├── proxy/             # HTTPS MITM proxy + /detect + /stats + block mode
│   └── telemetry/         # Platform telemetry (no-op when air-gap)
├── internal/
│   ├── autostart/         # Auto-start (systemd, launchd, Registry)
│   ├── auditlog/          # Audit logging (metadata only, encrypted at rest)
│   ├── catrust/           # CA trust setup (Linux, macOS, Windows)
│   ├── certificate/       # ECDSA P-256 CA generation
│   ├── certinit/          # First-run certificate setup
│   ├── detectors/         # 630 regex patterns (parity with Platform + Scanner)
│   ├── enterprise/        # Enterprise features (config hash, verify, gate)
│   ├── iocpull/           # IOC pull client (Platform telemetry, optional)
│   ├── lenscorrelation/   # Lens signal correlation receiver
│   ├── logging/           # Minimal stderr shim
│   ├── lsp/               # Language Server Protocol server
│   ├── notify/            # Desktop notifications (3 platforms)
│   ├── platform/          # Platform-aware paths (ConfigDir, DataDir, CacheDir)
│   ├── platformforward/   # Platform telemetry forwarding (opt-in)
│   ├── response/          # PII scanner, secret detector, guard
│   ├── scanner/           # Batch scanning
│   ├── securemem/         # Secure memory handling
│   ├── tray/              # System tray (fyne.io/systray)
│   ├── updater/           # Self-update mechanism
│   ├── verify/            # Cosign verification
│   └── webhook/           # Webhook notification manager
├── tests/load/k6/          # k6 load testing suite (7 scenarios)
├── configs/default.json    # Default configuration
├── Dockerfile              # Multi-stage scratch container
└── .github/workflows/      # CI/CD workflows
```

</details>

## Open-Source License

AegisGate Rampart is **open-source software** released under the Apache 2.0 license. All features are free to use, self-host, and modify. Enterprise support, compliance module mappings, and custom integrations are available by contacting sales@aegisgatesecurity.io.

| Edition | License | Features |
|---------|---------|----------|
| **Community** | Apache 2.0 | Local HTTPS MITM proxy, IDE plugins, 630 regex patterns (Platform canonical 573), Monitor & Block modes, 27 AI endpoints |

### IP Notice

AegisGate's core technologies are patent pending with the USPTO (Provisional App. Nos. 64/153,573–64/153,577, filed September 12, 2026; 64/174,824, filed October 12, 2026; and 64/180,722, filed October 20, 2026; and 64/184,057, filed October 26, 2026). Source code is © 2025-2026 AegisGate Security, LLC. Licensed under Apache 2.0.

## Roadmap-Adjacent Notes

- **Hardening is done** for the v0.11 line — scratch container, cosign-verified releases, zero CVEs; the next hardening target is independent third-party audit.
- **Pattern growth is corpus-first:** new patterns land only with benign-corpus adjudication and full Platform/Scanner/Rampart parity.
- **Detection stays deterministic.** ML was withdrawn org-wide 2026-11-23; if a future capability can't pass the corpus protocol with inspectable rules, it doesn't ship.
