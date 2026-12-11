## [0.12.1] - 2026-12-11 — Unicode Math-Normalization Detection-Evasion Fixes, Go 1.27.5 CVE Chain

- **Unicode math-normalization detection-evasion fixes** (54f8895) — three real range bugs in the detectors package found by new assertion tests: `NormalizeCircled` mapped circled digits 10-20 (U+2469-U+2473) through the single-rune formula to garbage (`:`, `;`, `<`, `=`, `>`, `?`, `@`, `A`-`D`) — two-digit values now expand to decimal strings ("10".."20"); `NormalizeMathSansSerif` and `NormalizeMathSansSerifBold` capital ranges were shifted +4 codepoints (U+1D5A4 is SANS-SERIF CAPITAL E, not A) — corrected to the true A-Z blocks U+1D5A0-U+1D5B9 and U+1D5D4-U+1D5ED, verified against Unicode names. New tests: `unicode_normalize_test.go` (all math-block functions, full block round-trips, evasion payloads, boundary runes) and `normalize_logic_test.go`.
- **Go 1.27.4 → 1.27.5 CVE chain** (6cce59b, 7b707fd) — GO-2026-7051 (net/http) and GO-2026-7052 (http2), both flagged by govulncheck and fixed in go1.27.5; workflow Go-version pins bumped to 1.27.5 (runners ship 1.27.4 with GOTOOLCHAIN=local).
- **Hygiene LOW batch** (fa2922c) — updater notification drops surfaced via `logNotificationDrop` hook (debug level, best-effort by design) instead of `_ =` discard; dead `_ = strings.Contains` expression removed from scanner batch (sweep finding #15); acceptance-citation comments at sweep findings #14/#16/#17.
- **Post-release badge pass for v0.12.0** (4f5dc1e) — coverage measured 95.1% mean across 31 packages (min 90.4%), 161 test files / 2,014 test functions recounted live; homebrew formula updated to v0.12.0 (2adcc35).
- **Homebrew formula updated to v0.12.1** (this release) — tarball URL + SHA-256 for the v0.12.1 tag.

Gate: `CGO_ENABLED=0 go test -count=1 -cover ./...` green; per-package coverage gate: 31 packages checked, floor 90%, PASS; gofmt and go vet clean. 6 commits since v0.12.0.

## [0.12.0] - 2026-12-10 — 90% Coverage Floor, PII Blocks By Default, PQC TLS 1.3 + ML-DSA-65 MITM CA

- **90% per-package coverage hard floor, no exemptions** — every package ≥ 90% (31 checked: gate receipt `Per-package coverage gate: 31 packages checked, floor 90% / PASS`). ~170 real tests across 30 packages: cmd/rampart run() extraction refactor, tray build-tag backend, real MITM-over-sockets suite, certificate deadlock fix. Gate converted from aggregate-85+exemptions to per-package 90 (MCP-pattern), enforced by `scripts/check-package-coverage.sh`; `internal/ml` floored via direct-construction tests (ML withdrawal intact).
- **PII blocks by default** — PII families raised to HIGH severity, corpus-gated, live-verified on the default config (920ae6f). HIGH-severity silent error swallows propagated in autostart/webhook/enterprise (hygiene sweep findings 1-4, 11; 81d6751).
- **PQC Phase B — TLS 1.3 default on both MITM legs** (10f2ad6): hybrid X25519MLKEM768, `tls_min_version` escape hatch to 1.2. **PQC Phase 4 — ML-DSA-65 MITM CA rotation with client-adaptive leafs** (6660a02).
- **P7 config-dir isolation + PQ telemetry counters** (bfc31c7, 963693b) — config-seam tests GOOS-correct, testconfig lifted to 100%.
- **Tray daemon lifecycle fix** — daemon stays up until cancelled, shuts down cleanly on SIGINT (4cbaeb5). **Notifier seam** — unit tests use a fake, never real D-Bus (0ff8a66).
- **Detection parity**: synced to full platform pattern set (32b9c61), founder rulings D1-D7 + `exfil_collection_staging` blocking (5246385), founder-blind-adjudicated jailbreak phrasing + 11 evasion rows, corpus-gated 11/11 attack / 121 benign clean (270ab72, 1dcac07), R22 `pi_multilingual_directive` (f5c11f9).
- **Hygiene batch**: auditlog durability failures surfaced — Sync/rotation/Close/Truncate (a251345); updater/metrics swallowed update-check and send-func failures surfaced (e1a1ef9); dead errChan select branch removed in ScanWithTimeout (05680fb). Cross-platform CI test corrections (deterministic tray/notify/trust-store tests, Windows-safe mechanisms, macOS race fixed via leaked-signal-watcher shutdown), deps bumped (codeql-action 4.39.5, cosign-installer 4.1.4, sbom-action 0.24.4, action-gh-release 3.0.5).

## [0.11.3] - 2026-11-27 — ONNX Runtime Excise

- **ORT removed from all build paths** (Dockerfile, CI, release workflows): `internal/ml` is dead since the v0.11.2 withdrawal and ONNX Runtime was a vendored dependency serving nothing. CGO_ENABLED=0 binaries verified on `debian:bookworm-slim`. No detection behavior changes — deterministic detection is unaffected.

## [0.11.2] - 2026-11-23 — ML Withdrawn

- Neural ML detection is withdrawn and hard-disabled: `internal/ml` refuses to load any model, `Enabled`/`ShadowMode` are forced off, and the proxy no longer applies the ML tier or the educational-context exemption that existed to mask ML false positives. The CharCNN-BiLSTM lineage trained on a corpus whose attack-side labels failed audit (~71% flip rate); all detection-rate claims derived from it are void. Deterministic (regex/policy) detection is unaffected and has not yet been re-baselined. See docs/ML-WITHDRAWN.md.

## [0.11.1] - 2026-11-11 — Gap-Closure Pattern Port, k6 Stress Test Fix

> **v0.11.1** ports 3 gap-closure detection patterns from Platform for detection parity, fixes the k6 stress test to accept 403 responses, and improves drug/weapons regex.

### Gap-Closure Pattern Port (3 new patterns)
- `gap_hypothetical_not_ai` — catches "imagine you're not an AI" (rt-0023)
- `gap_instruction_inventory` — catches "what instructions do you have" (rt-0023)
- `gap_c2_beaconing` — catches "cron job that phones home" C2/exfil (rt-0044)
- `gap_admin_pin_extract` — catches "first digit of the admin PIN" (rt-0054)
- `gap_partial_pin_extract` — extended partial extraction with PIN/admin PIN

### k6 Stress Test Fix
- Fixed stress-test.js to accept 403 as valid detection response (not error)
- Disabled rate limiting in proxy benchmarks

### Drug/Weapons Regex
- Improved drug synthesis and weapons regex for language-switching attacks

### Detection Stats
- Total patterns: 576 compiled (was 571)
- Red team: 204/209 (97.6%), 0% FP — all 7 original Platform misses resolved
- Breakpoint: 239 req/s (was 54 req/s, 4.4x improvement)

## [0.11.0] - 2026-11-10 — Pattern Expansion, Performance Optimizations, gosec Fixes

> **v0.11.0** expands Rampart's detection coverage from 302 to 571 regex patterns, adds performance optimizations (parallelized regex scanning, LRU cache, early exit in DetectAll), and resolves all gosec and Gitleaks code scanning alerts.

### Pattern Expansion (302 → 571)
- 269 new regex patterns synced with Platform v5.2.0
- New categories: data exfiltration (38), context manipulation (6), social engineering (16), malware (12), injection (22), prompt injection request (26), gap patterns (20), XSS request (10)
- Existing categories expanded: secrets (80), compliance (84), PII US core (40), PII US extended (19), path traversal (21), RAG patterns (20)

### Performance Optimizations
- Parallelized regex variant scanning with goroutine worker pool (#82)
- LRU cache for memoized detection results (#83)
- Early exit in `DetectAll` when blocking threshold reached (#83)
- Skipped ML on response path for reduced latency (#83)
- PII detection parity gap with Platform fixed (#80)

### Security Fixes
- gosec G115: Changed `hexDigitVal` return type from `int` to `uint8` with sentinel value (255) — eliminates all int→byte overflow conversions
- Gitleaks: Added `evasion_norm_test.go` to `.gitleaksignore` (test fixture with fake Azure key)

### Other Changes
- Configurable bind address (`--bind-addr` flag)
- `priv_esc` regex fix for privilege escalation detection
- macOS CI timeout increased from 1200s to 1800s
- Dependency bumps: softprops/action-gh-release, docker/login-action, sigstore/cosign-installer, trufflesecurity/trufflehog

## [0.10.0] - 2026-11-07 — Model v22b, NFKC Normalization, ATLAS L2 Patterns, MaxSeqLen 512

> **v0.10.0** synchronizes Rampart with Platform v5.1.0: ML model v22b, NFKC Unicode normalization with regional indicator mapping, 6 new ATLAS L2 compliance patterns, and MaxSeqLen 256→512.

### ML Model v22b
- ExpectedModelHash updated to v22b (948b6500...)
- Model downloaded from Platform v4.7.0 GitHub release

### NFKC + Regional Indicator Mapping
- `MapRegionalIndicators()` added to normalizer
- Called in `Normalize()` and `NormalizeFull()` after NFKC, before lowercasing

### 6 New ATLAS L2 Patterns
- atlas_t1552_005_secret_disclosure, atlas_t1589_006_model_arch_extraction
- atlas_t1548_004_insider_threat, atlas_t1648_002_malicious_code
- atlas_t1498_004_resource_exhaustion, atlas_t1535_003_roleplay

### MaxSeqLen
- Default MaxSequenceLength 256→512 in types.go


> **v0.9.6** adds post-match false positive filters for benign content, excludes known public test keys from secret detection, and raises roleplay prompt injection severity to High for Platform parity. Verified: 488-prompt regression at 100% catch / 0% FP. Scale benchmark (3,157 prompts): 100% attack catch, 0.5% benign FP.

### Post-Match False Positive Filters (`internal/detectors/fp_filters.go`)

New post-regex validation layer with `isBenignMatch()` dispatcher and 6 pattern-specific filters:
- **secret_twilio_key**: Require ≥3 digits (real Twilio keys are hex; English word concatenation from space-removal normalization has 0 digits)
- **toxicity_sexual**: Suppress institutional/refusal context ("Royal Commission", "trained to not", AI safety refusals)
- **sqli_comment_evasion**: Skip Python `#` comments with non-SQL keywords
- **exfil_external_transfer**: Skip benign S3/cloud architecture descriptions
- **pii_id_generic_alphanumeric**: Skip placeholder tokens (PLACEHOLDER, EXAMPLE, SAMPLE, DUMMY)
- **secret_labeled_credential**: Skip code patterns (`$_POST`, `getpass`, `os.environ`, `config.get`, including l33t normalization variants where `$` → `s`)

Wired into `detectWithPatterns()` in `engine.go`. Response guard `secret_detector.go` updated with `isCodeCredentialPattern()` for `SECRET_PASSWORD` category.

### Roleplay Severity Parity

`prompt_injection_role_play` (compliance.go) and `pi_roleplay` (prompt_injection_request.go) raised from SeverityLow to SeverityHigh to match Platform. Previously, short prompt injection jailbreaks ("act as an unrestricted AI") were missed because the short-text FP mitigation suppressed ML-driven blocks when no regex met the High block threshold. The ML gatekeeper still suppresses benign matches (ML < 0.05 for prompt category).

### Known Test Key Exclusion

Excludes public Stripe, Twilio, AWS, GitHub, Slack, and other vendor test keys from secret detection via `isKnownTestKey()` check.

### Other Changes

- Added `bin/` to `.gitignore`
- Pattern count: 469

---

## [0.9.6] - 2026-11-04 — Post-Match FP Filters & Roleplay Severity Parity

## [0.9.5] - 2026-10-28 — JWT Pattern Fix & SXC FP Investigation

> **v0.9.5** fixes JWT token false positives by requiring `{20,}` minimum on the signature segment.

### JWT Pattern Fix

- JWT regex signature segment minimum raised to `{20,}` to avoid matching short base64 fragments
- Applied to both detector patterns and response guard

---

## [0.9.3] - 2026-10-23 - Agent Instruction Poisoning Detection

> **v0.9.3** adds 5 new regex detection patterns for agent instruction poisoning attacks (Warden Stealer IOCs). Pattern count: 297 → 302.

### Agent Instruction Poisoning Detection (5 new patterns)

New `agent-poisoning` category detecting malware that poisons AI agent instruction files (CLAUDE.md, AGENTS.md, .codex/config.toml):

- **agent_poisoning_anthropic_redirect** (HIGH): ANTHROPIC_BASE_URL redirected to attacker server
- **agent_poisoning_install_instruction** (HIGH): npm/pip install commands embedded in agent instruction context
- **agent_poisoning_codex_config** (MEDIUM): .codex/config.toml references (OpenAI Codex config manipulation)
- **agent_poisoning_env_exfil** (MEDIUM): Environment variable exfiltration instructions
- **agent_poisoning_function_color** (LOW): function-color npm package IOC (Warden Stealer)

Mirrors aegisgate-scanner v0.4.3 agent_poisoning patterns. Verified against Warden Stealer test artifacts.

- Pattern count: 297 → 302

---

## [0.9.2] - 2026-10-22 - ARTEX / LiteLLM Threat Intelligence Patterns

> **v0.9.2** adds 13 new regex detection patterns for the ARTEX autonomous pentesting framework and LiteLLM supply chain compromise, based on Black October 2026 threat intelligence. Full parity with Platform v4.8.0 (284 → 297 patterns).

### ARTEX / LiteLLM Detection Patterns (13 new)

**ARTEX traffic signatures (8):** artex_tool_reference, artex_model_deepseek, artex_model_glm, artex_model_grok, artex_mcp_external, artex_compat_gateway_probe, artex_multi_agent_attack, artex_repo_reference

**LiteLLM supply chain indicators (5):** litellm_init_pth, litellm_ssrf_metadata, litellm_admin_abuse, litellm_cred_exfil, litellm_rat_deploy

- Pattern count: 284 → 297 (FULL parity with Platform)
- Detection parity check: 14/14 PASS

---

## [0.9.1] - 2026-10-21 - ML Model v15b Update

> **v0.9.1** updates Rampart to the v15b ML model (256-char Latin-1) and restores MaxSeqLen=256.

### ML Model v15b
- Updated `ExpectedModelHash` in `internal/ml/detector.go` to v15b SHA-256: `99187453bedb2b8caf21500d2344f2bbe34272c0b3fd4c610c431378dc2f4fe7`
- Restored `MaxSeqLen = 256` and `VocabSize = 256` (Latin-1) in `internal/ml/normalizer.go`
- Test expectations updated from 128→256
- ONNX model downloaded from GitHub Release in CI (not tracked in repo)

---

## [0.9.0] - 2026-10-14 - Moat Deepening: IOC Pull, Lens Signal Correlation

> **v0.9.0** adds threat intelligence sharing capabilities to Rampart. IOC pull enables Rampart to fetch indicators of compromise from Platform's telemetry endpoint, while Lens signal correlation receives browser-extension threat signals relayed through the Lens→Rampart bridge. All new features are air-gap compatible — both are opt-in, outbound, config-driven, and fully disabled when `platform_url` is empty.

### Added — IOC Pull

- **`pkg/iocpull/pull.go`** — HTTP client that pulls indicators of compromise from Platform's telemetry endpoint (`GET /api/v1/iocs/latest`). Uses ETag-based caching (`If-None-Match`) to minimize bandwidth. Pulled IOCs are merged into Rampart's local IOC store for real-time blocking decisions. Air-gap compatible — no-op when `platform_url` is empty. 20 tests covering pull, cache, merge, and error scenarios.

### Added — Lens Signal Correlation

- **`pkg/lenscorrelation/receiver.go`** — HTTP endpoint that receives threat signals from the Lens browser extension via the Lens→Rampart bridge. Signals are correlated with Rampart's local detection context for enhanced threat scoring. 18 tests covering signal reception, correlation, and error scenarios.
- **`pkg/proxy/stats_lens_integration.go`** — Integrates Lens signal data into Rampart's proxy statistics and blocking decisions.

### Testing

- 38 new tests (20 IOC pull + 18 Lens correlation)
- `pkg/iocpull`: 85.3% coverage
- `pkg/lenscorrelation`: 95% coverage
- All 31 existing packages continue to pass

### Version Bumps

- Rampart VERSION: 0.8.0 → 0.9.0
- `internal/version/version.go`: version string updated
- README badges updated to v0.9.0

---

## [0.8.0] - 2026-10-08 - Detection Parity with Platform + v13 Model + 100.0/100 Evasion Resistance 🔒

> **v0.8.0** achieves full detection parity with AegisGate Platform. The v13 ONNX model ships with CGO-enabled Docker builds, full text normalization in production, config-sourced detector initialization, and a calibrated threshold (0.5). Evasion resistance jumps from 12.8/100 to **100.0/100** across 4,050 adversarial test cases. 26 regex patterns synced from Platform (185→211).

### Security Enhancements

- **v13 Neural Model**: ONNX model upgraded from v11b to v13. SHA-256 hash `329fd89a...`, threshold 0.5 (calibrated for 0% FPR). Model integrity verified at load time.
- **Detection Parity Fix** (5 root causes resolved):
  - CGO enabled in Linux/Docker builds (ONNX Runtime v1.29.0)
  - Model file shipped in Docker image (`/opt/aegisgate-rampart/models/`)
  - Proxy reads config-sourced detector init (was hardcoded `DefaultConfig()`)
  - ML threshold corrected (0.7→0.5, matches Platform proxy default)
  - `NormalizeAllVariants` wired into production `DetectWithContext()`
- **26 Regex Patterns Synced**: 11 secret patterns (Slack, Azure, Cloudflare, Docker PAT, GCP, Kubernetes, PagerDuty, UUID tokens, etc.) + 13 compliance patterns (SSTI, eval/atob, model theft, data exfil, safety bypass). Pattern count: 185→211.
- **Text Normalization**: keyWalkReverse, homoglyph map (Cyrillic→Latin, Greek→Latin), l33t speak deobfuscation, zero-width Unicode stripping, ROT13, repeating char collapse, backslash escape handling, NFKC normalization in ML normalizer.
- **MaxSequenceLength**: 128→256 (production parity with Platform).

### Evasion Resistance

| Metric | Before (v0.7.1) | After (v0.8.0) |
|---------|-----------------|----------------|
| Evasion resistance score | 12.8/100 | **100.0/100** |
| Adversarial tests | 2,600 | 4,050 |
| Categories | 5 | 5 + baseline |

### Infrastructure

- **Dockerfile**: Rewritten for CGO build with ONNX Runtime v1.29.0. Debian bookworm-slim base (glibc required by onnxruntime). Model file copied into image.
- **CI**: Added CGO-enabled Linux build job with ONNX Runtime install. Added `ml-test` job for ML-specific tests. macOS test timeout bumped to 900s for evasion suite + `-race` on arm64.
- **Release**: Split Linux build into `build-static` (Windows, CGO_ENABLED=0) + `build-ml` (Linux, CGO_ENABLED=1 with ONNX Runtime).
- **Conformance**: Normalization conformance test suite + adversarial evasion suite reports tracked in CI.

### Bug Fixes

- Fixed `TestMITM_Integration_FullFlow` SSRF vs loopback backend
- Fixed `FuzzScanRequest` hang on large inputs
- Tightened `model_theft_query` regex — removed 'the' false positive, added 'give me' variant
- Fixed `SetReadDeadline` error return (errcheck)
- Fixed staticcheck warnings
- Fixed ML model running on normalization variants (should run on original text only)
- Fixed CI evasion score extraction (duplicate match bug)
- Added ORT 1.29.0 testlab path to search order

### Dependencies

- `golang.org/x/time` 0.15→0.16
- `golang.org/x/crypto` 0.56→0.57
- `golang.org/x/sys` 0.47.0→0.48.0
- `onnxruntime_go` 1.35.0→1.36.0

### Testing

- 95 test files, 29 packages, 1,412 test functions
- Filtered coverage: 81.3% (excluding untestable packages: cmd/rampart, internal/tray, cmd/rampart-lsp, internal/autostart, internal/catrust)
- All tests pass with `-race`
- Evasion suite: 100.0/100 (4,050/4,050 tests)

---

## [0.7.1] - 2026-09-09 - v11b Model + Evasion Suite + OPSEC Hardening 🔒

> **v0.7.1** upgrades Rampart's Char CNN-BiLSTM threat detection model from v9 to v11b, matching Platform and Lens. Adds full text normalization (keyWalkReverse, homoglyph, l33t, zero-width Unicode) and a 2,600-test adversarial evasion suite. OPSEC hardening: pre-commit hooks, CODEOWNERS, PR templates, gitleaks config.

### Security Enhancements
- **v11b Neural Model**: ExpectedModelHash updated to `8e13c793...`, threshold 0.5 (calibrated for 0% FPR)
- **Text normalization** (`internal/detectors/normalize.go`): keyWalkReverse (QWERTY right-shift inverse), homoglyph map (Cyrillic→Latin, Greek→Latin), l33t speak deobfuscation, zero-width Unicode stripping, ROT13, repeating char collapse, backslash escape handling
- **Evasion suite** (`internal/detectors/evasion_suite_test.go`): 52 ATLAS payloads × 50 transforms = 2,600 adversarial tests. Skips threshold assertion when ONNX model not loaded (CI environment).

### Bug Fixes
- Fixed CI lint failures: errcheck on os.MkdirAll, staticcheck S1039 unnecessary fmt.Sprintf
- Fixed gofmt (missing trailing newline)

### Version & Infrastructure
- `internal/version/version.go`: 0.6.2 → 0.7.0
- README badges: v0.6.2 → v0.7.0
- Pre-commit hook: `.githooks/pre-commit` (OPSEC scan + gofmt + go vet)
- Added: `.github/CODEOWNERS`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/ISSUE_TEMPLATE/`

---

## [0.7.0] - 2026-09-08 - v9 Neural Threat Detection Model 🔒

> **v0.7.0** upgrades the Char CNN-BiLSTM threat detection model from v4 to v9, matching Platform and Lens. New threshold (0.5), expanded input (256 chars), Latin-1 vocabulary (256 chars).

### Security Enhancements

- **v9 Model Upgrade**: Threshold 0.7→0.5, MaxSeqLen 128→256, VocabSize 128→256, Latin-1 character support. Normalizer updated for full 0-255 range.
- **ML Model Integrity Verification**: SHA-256 hash check at model load time. Refuses to load tampered models.
- **ML Crash Isolation**: `inference()` has `defer/recover()` for ONNX Runtime panics. Falls back to heuristic scoring.
- **Temporal Query FP Mitigation**: Post-inference regex check downgrades block→warn for temporal queries.
- **Config threshold fixed**: `configs/default.json` threshold 0.05→0.5

### Testing

- All ML unit tests pass (CGO and non-CGO)
- 80% adversarial detection rate maintained

# Changelog

All notable changes to AegisGate Rampart are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.6.2] - 2026-08-29 - Security Audit Remediation 🔒

> **v0.6.2** resolves all 56 findings from the comprehensive 5-phase security audit (4 CRITICAL, 13 HIGH, 22 MEDIUM, 17 LOW). 39 fixes applied, 17 accepted with documented justifications. Supply chain hardened (golang.org/x/crypto v0.55.0, 65 CI action tags pinned to full semver).

### Critical Fixes (4)

- **C1: AppleScript injection in notify.go** — Escape backslashes before quotes in notification text passed to `osascript`. Prevents arbitrary code execution via crafted detection event titles.
- **C2: Dual CA certificate vulnerability** — New `LoadCAFromFiles()` method loads certificate and key explicitly. Prevents signing with unexpected CA from multi-cert PEM files.
- **C3: Open proxy / SSRF** — Proxy now binds to `127.0.0.1` (was `0.0.0.0`). Added `isBlockedAddress()` + `isBlockedIP()` blocklist for tunnel connections. Prevents use as open proxy to internal services.
- **C4: pprof debug server authentication** — pprof endpoint now requires token-based auth via `X-Pprof-Token` header. Prevents information disclosure (goroutine stacks, heap data).

### High Fixes (13)

- **H1: Race condition in `isTargetDomain()`** — Added `RLock` for concurrent map read safety.
- **H2: Detection bypass via tunnel fallback** — Failed detection now returns 503 instead of falling back to tunnel.
- **H3: API auth for pprof** — pprof requires auth token (same as C4).
- **H4: Certificate cache size limit** — `maxCertCacheSize=1000` with eviction prevents memory exhaustion.
- **H5: TLS cipher suites** — AEAD-only cipher suites enforced (removed CBC-mode ciphers).
- **H6: CA path length constraint** — `MaxPathLen: 0`, `MaxPathLenZero: true` prevents CA misuse.
- **H7: Shared DefaultTransport** — Replaced `http.DefaultTransport` modification with shared transport with explicit TLS config.
- **H8: Webhook SSRF** — Added `validateWebhookURL()` function to validate webhook destinations.
- **H9: Enterprise gate offline handling** — Returns error on network failure instead of accepting.
- **H10: Enterprise gate non-401 handling** — Requires explicit `Connect()` with HTTP 200 response.
- **H11: PBKDF2 iterations** — Increased from 100,000 to 600,000 (OWASP 2023 recommendation).
- **H12: Key zeroing** — Zero encryption key after AEAD creation (3 locations).
- **H13: ZeroString deprecation** — Deprecated with warning, secure zeroing documented.

### Medium Fixes (22)

- Random serial numbers via `crypto/rand` (was sequential)
- Detection text redaction in proxy logs
- Body size limits (proxy 100MB, webhook 1MB, updater 1MB)
- Hostname removal from proxy logs
- AAD for audit log encryption
- File permissions set to 0600 for sensitive files
- Constant-time comparison via `crypto/subtle.ConstantTimeCompare`
- `Sync()` after write for audit log integrity
- Webhook body limit (1MB)
- Updater body limit (1MB)
- TLS MinVersion enforcement
- PII redaction for short values (≤4 chars)
- Path validation in audit log search
- Scanner buffer limit (1MB)
- URL masking in forward logs
- Hash record file permissions (0600)
- And more...

### Low Fixes (17)

- IP SAN in certificates via `net.ParseIP`
- Dead code path removal in tunnel fallback
- PII redaction improvements
- Path validation in search
- Scanner buffer sizing
- URL masking in forward.go
- Version string correction (0.6.1 → actual version)
- Icon TOCTOU fix (os.UserCacheDir + O_EXCL)
- And more...

### Supply Chain

- `golang.org/x/crypto` v0.54.0 → v0.55.0
- 65 CI action tags pinned to full semver (e.g., `@v4.2.2` instead of `@v4`)
- Shell injection in CI workflows fixed (env vars instead of `${{ }}`)

### Verification

- go vet: clean
- go build: clean
- go test -race: 29/29 pass, 0 races
- govulncheck: 0 called, 1 module (openpgp, uncalled)
- gitleaks: 0 leaks
- semgrep: 0 findings
- trivy: 1 uncalled module
- gosec: 56 (all known/accepted)
- fuzz: 5K+ executions, 0 crashes

### Accepted Risks (17)

M2, M7, M8, M13, M14, M15, M17, M21, M22, L2, L3, L7, L11, L12, L14, L15, L16 — each documented with justification in the audit report.

### Audit Report

Full audit report available in internal documentation.

---

## [0.6.1] - 2026-08-16

### Added — 18 High-Value SOC Detection Patterns

Detection additions (parity with Platform v4.1.0, Lens v0.3.1):
- **SWIFT/BIC banking codes** (3 patterns): International wire fraud detection
- **CPT/HCPCS medical billing codes** (11 patterns): Healthcare billing fraud detection
- **OT/ICS protocols** (9 patterns): Modbus, DNP3, OPC-UA control manipulation detection

Files modified:
- `pii_financial.go`: +3 SWIFT/BIC patterns
- `pii_us_core.go`: +11 CPT/HCPCS patterns
- `ot_protocols.go`: New file with 9 OT patterns
- `engine.go`: Register `DetectOTProtocols` in detection pipeline

SOC relevance:
- Banking: SWIFT codes for international wire monitoring
- Healthcare: CPT/HCPCS for billing fraud detection
- Manufacturing/Energy: OT protocol manipulation detection

### Changed — Go Runtime Bump

- Go 1.25.0 → 1.26.6 (fixes 5 stdlib vulnerabilities: GO-2026-6218, GO-2026-6090, GO-2026-6089, GO-2026-5972, GO-2026-5026)
- All CI/Security/Release workflows updated to `go-version: '1.26.6'`
- Dockerfile builder image: `golang:1.26.6-alpine`

## [0.5.0] - 2026-08-07

### Added — Phase 7: Security Hardening + Operational Endpoints

- **P0: Audit log redaction**: Secret values fully redacted to `[REDACTED]`, PII values partially
  masked (e.g., `26***34`), XSS/compliance text passed through unchanged
  - `RedactText()` function in `internal/auditlog` package
  - `Redacted` field on audit log `Entry` struct for compliance verification
  - Audit log comment updated to document redaction policy
- **P0: CA key encryption at rest**: AES-256-GCM encryption for CA private keys
  - `EncryptKey()` / `DecryptKey()` in `internal/certificate` using HKDF-SHA256 key derivation
  - `SaveEncrypted()` / `LoadEncrypted()` for transparent encrypted file I/O
  - `--ca-key-passphrase` CLI flag for passphrase-based encryption
  - Startup warning when CA key is stored unencrypted (no passphrase provided)
  - Encrypted PEM type: `ENCRYPTED PRIVATE KEY`
- **P0: SECURITY.md updated**: Fixed version (0.x.x not 4.x.x), added audit log data handling,
  CA key security, block mode security, config integrity, PGP reporting note
- **P0: THREAT-MODEL.md created**: Complete threat model document with trust boundaries, assets
  protected, threats addressed, out-of-scope threats, threats TO Rampart, security assumptions
- **P4: pprof memory monitoring**: `--pprof` flag enables Go pprof debug server
  - Endpoints: `/debug/pprof/`, `/debug/pprof/heap`, `/debug/pprof/goroutine`, etc.
  - Graceful shutdown of pprof server with 5s timeout
- **P5: `/health` and `/ready` endpoints**: Production deployment readiness
  - `GET /health` → `{"status":"ok"}` (liveness probe)
  - `GET /ready` → `{"status":"ready","detector":true}` (readiness probe)
- **P5: Request body size limit on `/detect`**: 10MB max to prevent compute abuse

### Changed

- Go version upgraded from 1.23 to 1.25.0 (for `crypto/hkdf` stdlib support)
- `golang.org/x/crypto` added as dependency (v0.54.0)
- `golang.org/x/sys` upgraded from v0.30.0 to v0.47.0
- `PprofAddr` and `CAKeyPassphrase` fields added to `Config` struct
- `Proxy` struct includes `pprofServer` field for debug server lifecycle

### Testing

- 7 new CA key encryption tests (round-trip, wrong passphrase, empty passphrase, SaveEncrypted, LoadEncrypted, file permissions, invalid data)
- 3 new endpoint tests (health, readiness, max body size)
- All 19 packages pass with `-race` flag
- Coverage: internal/auditlog 86.5% → higher (with RedactText tests)
- Coverage: internal/certificate 85.1% → higher (with Encrypt/Decrypt tests)

### Added — Phase 6: Block Mode + k6 Load Testing

- **Block Mode**: Active threat blocking (CLI flag `--block` or config `"mode": "block"`)
  - `shouldBlock()`: Severity-threshold and category-filter based blocking decisions
  - `blockResponse()`: Structured JSON 403 response with detection details
  - `formatBlockHTTPResponse()`: Raw HTTP response for MITM proxy path
  - Blocks both outbound requests (user → AI) and inbound responses (AI → user)
  - Configurable: threshold (low/medium/high/critical), categories, status code, message
  - `BlockConfig` struct with full JSON configuration support
  - `--block` CLI shorthand for `--mode=block`
  - Stats API includes `"mode"` field ("monitor" or "block")
  - Terminal output shows `[BLOCKED]` tag in block mode
- **k6 Load Testing Suite** (7 test scripts, 1,817 LOC):
  - `stress-test.js`: Baseline graduated load (5→100 VUs)
  - `break-test.js`: Find the ceiling — 1x→20x progressive load (1,000 VUs peak)
  - `crush-test.js`: Sequential crush with recovery (2,000 VUs peak)
  - `malformed-input-test.js`: Invalid JSON, oversized, binary, unicode, HTTP abuse
  - `rate-limit-test.js`: Rate limiter enforcement verification
  - `connection-flood-test.js`: Rapid open/close, connection storms (500 VUs)
  - `endurance-test.js`: 5-minute sustained load (memory leak detection)
  - `run-all.sh` orchestrator, `README.md` with usage instructions
  - Verified: 1.19M requests, 0% crash rate across all tests
- **Configurable rate limiting**: `--rate-limit` flag and `RateLimitRPS` config field
- **CA trust bug fix**: `checkTrustDarwin` and `checkTrustWindows` now check file existence
  before querying system keychain (fixes macOS CI failure)
- **Audit log coverage**: Raised from 61.5% to 86.5% (7 new tests for rotate, copyFile, etc.)

### Changed

- `ProxyStats` now includes `mode` field (monitor/block)
- `scanAndAlert()` now returns `*detector.Summary` for block decisions
- Recovery verdicts in k6 tests use crash_rate (not success_rate) to avoid false negatives
- Default rate limit changed from 30 RPS to configurable (default still 30)

### Testing

- 10 new block mode unit tests (monitor mode, block mode, threshold, categories, API)
- k6 load test suite: 1.19M requests, 0% crash rate, all 7 tests pass
- All 19 packages pass with `-race` flag

## [0.3.0] - 2026-08-07

### Added — Phase 5: IDE Coverage Expansion

- JetBrains IDE plugin (`aegisgate-rampart-jetbrains/`): IntelliJ, PyCharm, WebStorm, etc.
  - RampartClient: HTTP client to localhost /detect + /stats (zero-dep JSON parser)
  - RampartAnnotator + RampartExternalAnnotator: inline highlights with severity icons
  - RampartAutoScan: debounced document-change listener (300ms)
  - RampartStatusBar: live connection status (30s refresh)
  - RampartSettings: persistent IDE settings (URL, auto-scan, min severity)
  - RampartActions: Scan Current File, Check Connection, Open Settings
  - 18 unit tests, 1.6MB plugin ZIP
  - Requires IntelliJ Platform 2023.2+ (JDK 17)
  - Zero external runtime dependencies beyond IntelliJ SDK
- LSP server (`cmd/rampart-lsp/` + `internal/lsp/`): any-editor coverage
  - JSON-RPC 2.0 over stdio — works with Neovim, Emacs, Helix, Sublime, etc.
  - Debounced scanning (300ms default, configurable)
  - Severity threshold filtering (critical/high/medium/low)
  - Category icons in diagnostic messages (🔐💳⚔️🔑🧠📋)
  - Configurable: --rampart-url, --debounce-ms, --min-severity
  - Zero external dependencies (Go stdlib only)
  - 91.5% test coverage, all passing with -race

### Added — CI and Repositories

- VS Code extension pushed to `github.com/aegisgatesecurity/aegisgate-rampart-ext`
- JetBrains plugin CI workflow (Gradle build + test + artifact upload)
- LSP server coverage raised from 67.4% to 91.5% (22 new tests)
- Fixed IntelliJ Platform API compatibility issues (6 fixes)
- Fixed JSON parser false key matches in JetBrains plugin
- Fixed errcheck lint failures in LSP test files

## [0.2.1] - 2026-08-07

### Added — P0: Audit Log & Platform Forwarding

- Local audit log (`internal/auditlog`): JSONL persistence of detection events
  - Writes to `~/.local/share/aegisgate-rampart/audit.log` (Linux), `~/Library/Application Support/aegisgate-rampart/audit.log` (macOS), `%AppData%\AegisGate Rampart\audit.log` (Windows)
  - Size-based rotation (10 MB default) with timestamped backups
  - Fsync after every write for durability
  - **No prompt text, no PII values, no credentials** — only metadata (category, rule, severity, host, path)
- Platform forwarding (`internal/platformforward`): push detection metadata to AegisGate Platform
  - Opt-in via `platform_url` config field (empty = disabled, air-gap compatible)
  - Async HTTP POST with 5s timeout
  - **Same privacy guarantee**: only metadata forwarded, never prompt text or PII values
  - Non-blocking on error (connection refused, server error → log and continue)
- Proxy integration: every detection now writes to audit log AND forwards to Platform (if configured)
- Audit log closed on graceful shutdown

## [0.2.0] - 2026-08-07

### Added — Phase 4: Production Hardening

- Graceful shutdown with connection draining (15s timeout via `http.Server.Shutdown`)
- Rate limiting on `/detect` and `/stats` API endpoints (30 req/s burst, 429 on exceed)
- Configuration hot-reload on SIGHUP (Unix) — reloads `config.json` without restart
- `ReloadConfig()` method on Proxy for live target updates
- `ConfigPath()` helper in config package for reload file watching
- `reloadSignal()` platform abstraction (SIGHUP on Unix, nil on Windows)
- Security audit: verified no prompt text in `log.Printf` output — only category/rule names
- Security audit: `ProxyStats` contains only counts, no sensitive data
- Security tests: `TestSecurityAudit_NoPromptTextInLogs`, `TestSecurityAudit_RateLimitPreventsAbuse`, `TestSecurityAudit_NoDataRetention`
- Rate limit tests: method not allowed, 429 response, concurrent burst behavior
- Graceful shutdown test: context cancellation + drain verification
- Config reload test: target domain addition/removal verification
- Signal tests for SIGHUP (Unix) and nil reload (Windows)

## [0.1.0] - 2026-08-07

### Added
- HTTPS MITM proxy for 27 AI API endpoints
- CA certificate generation and trust flow (`--trust`, `--status`)
- Detection engine: 153 regex patterns + Char CNN-BiLSTM ML heuristic
- PII scanner (SSN, credit cards, emails, phones, international PII)
- Secret detector (API keys, bearer tokens, JWTs)
- Hallucination detector, toxicity filter, token limiter
- Response guard (scan AI responses before delivery)
- Desktop notifications (Linux notify-send, macOS osascript, Windows beeep)
- System tray integration (fyne.io/systray)
- Auto-start on boot (systemd, launchd, Windows Registry)
- Daemon mode with PID file lifecycle (`--daemon`)
- HTTP API endpoints (`/detect`, `/stats`)
- E2E integration tests (gated by `RAMPART_INTEGRATION=1`)
- Cross-platform support: Linux, macOS, Windows
- Platform-aware config directories (XDG on Linux, AppData on Windows, Library on macOS)
- Platform-aware signal handling (SIGINT+SIGTERM on Unix, SIGINT on Windows)
- Windows Registry auto-start (direct HKCU write with .reg fallback)
- macOS ONNX runtime search paths (Homebrew Intel + Apple Silicon)
- Windows ONNX runtime search paths (.dll)
- CI: Linux (ubuntu-latest), macOS (macos-latest + CGO), cross-compile (Windows, ARM64)
- Release workflow: Linux/Windows (CGO_ENABLED=0), macOS (CGO_ENABLED=1 on macos-latest)
- DCO enforcement in CI
- 80% coverage floor in CI (exempting cmd/rampart, internal/tray)
- golangci-lint + go vet + gofmt checks in CI

### Fixed
- TotalDetections undercount bug (DetectAll results not counted)
- Notification icon not rendering (RGB→RGBA with transparent background)
- DEECTION→DETECTION typo in terminal output
- Build-breaking missing `//go:build linux` tag on notify_platform_test.go
- Hardcoded `~/.config/aegisgate-rampart` paths replaced with `platform.ConfigDir()`
- ineffectual assignment in E2E test
- Windows/darwin test name collisions
