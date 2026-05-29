# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.9.5] — 2026-04-21

### Security — Zero-Trust Edge Case Hardening

Finalized the production gateway configuration and hardened the interactive configuration `wizard` to close major "Hybrid mTLS" vulnerabilities identified during end-to-end testing.

- **Strict vs Hybrid mTLS Modes:** The wizard now natively asks the user to explicitly define the mTLS mode when operating over a network. `STRICT` enforces zero-trust certificate authentication for every connection, while `HYBRID` (`optional`) allows standard HTTPS connections for local UI frontends (like Open WebUI) running alongside the gateway.
- **Rogue WAN Mitigation (Subnet Binding):** When administrators select `HYBRID` mode, the wizard now dynamically forces them to bind LlamaQ to a specific network interface/IP (e.g., `192.0.2.100:11434`) instead of broad `0.0.0.0` binding, heavily mitigating the risk of exposing an unauthenticated proxy port to the wider WAN.
- **Client Deployment Auto-Verification:** Reworked the `cert enroll` base64 deployment payloads for Linux, macOS, WSL, and PowerShell. Payload scripts now execute fully autonomous, cross-firewall connectivity verifications loop-backs during the client installation process. Linux/macOS payloads leverage `curl` against `/api/version`, while Windows natively leverages TCP-layer check via `Test-NetConnection`.
- **Backend Refactoring:** Standardized the proxying topology globally to map the protected Ollama backend to `11435`, closing POSIX compatibility edge cases inside the `systemd` override `.conf` generation on Debian-based hosts (`printf` instead of `echo -e`).

## [0.9.4] — 2026-04-12

### Security — Unknown Unknowns Hardening Phase

Implemented a comprehensive defense-in-depth update focused on mitigating emerging 2025-2026 adversarial logic attacks and "unknown-unknown" edge cases identified during our adversarial audit blind-spot review.

- **Policy Puppetry Defense**: Extracting strings strictly from JSON format keys/values and explicitly added new detection categories (`<?xml`, `<policy>`, `[admin]`) to intercept semantic constraints masking.
- **Model Name Path Traversal Guards**: Added strict regex validation `^[a-zA-Z0-9][a-zA-Z0-9._-]*(:[a-zA-Z0-9._-]+)?(/[a-zA-Z0-9._-]+)*$` to `/api/generate`, `/api/chat`, `/api/embeddings`, and `/api/show` to explicitly prevent `../../` path traversal and implicit URL fetching injections.
- **Leetspeak Keyword Normalization**: Input inspector now normalizes common leetspeak substitutions (e.g. `b4sh`, `5ud0`) strictly in a secondary checking pass to detect obfuscated keywords without mangling original prompts.
- **Synchronous Egress Protection**: Ported the `StreamInspector` sliding-window checks into a direct synchronous string-checker in `forwardSync()`, fixing the gap allowing bypassing rules using block outputs.
- **Admin Endpoints Lockdown**: Added `/api/blobs` explicitly to `AdminEndpoints` configuration preventing model data poisoning over the proxy.
- **Feature Escaping Penalty**: Raw request structures (`raw=true`) bypass front-end agentic templates; mapped it as an alertable behavior applying a `30`-point static baseline penalty toward the Warn/Tarpit threshold.

## [0.9.3] — 2026-04-12

### Security — Adversarial Audit

Full attack surface review identified and closed **7 vulnerabilities** (2 critical, 4 high, 1 medium).

#### Critical
- **Uninspected `/api/embeddings` Prompt Relay**: Embeddings endpoint bypassed all 4 inspection layers (prompt inspector, payload decoder, entropy gate, acrostic detector). Added `OllamaEmbeddingsRequest` type with full JSON parsing, `sanitizeSquash`, `ScanText`, and `clampOptions`. Options are now clamped and the re-serialized body is forwarded to Ollama.
- **Blind `/api/show` Relay**: Body was forwarded with no size guard or model validation. Now parsed with model-required validation and body-size guard applied.

#### High
- **Unbounded Response Buffer (OOM DoS)**: `io.ReadAll(resp.Body)` on Ollama responses had no size limit. Attacker-controlled `num_predict` could cause multi-gigabyte heap allocation. Both `forwardSync` and `processAsyncEntry` now use `io.LimitReader(resp.Body, 100MB)`.
- **`num_predict` Bypass**: Clamping was gated behind `if stop exists`, allowing unlimited token generation by simply omitting `stop`. Now unconditionally clamped to 4096. Also added `num_gpu` (cap 128) and `num_thread` (cap 32) clamping.
- **Client-Controlled `X-Request-ID`**: Attacker-supplied header fed HMAC canary derivation, audit logs, and queue polling keys — enabling replay attacks, log injection, and response hijacking. Now always server-generated (UUIDv7).
- **Admin Endpoint Fingerprinting**: Tarpit returned `{"status":"ok"}` for admin endpoints (different from `/api/chat` format), enabling proxy detection. Default tarpit response now uses identical chat-format. Schema validator detail strings redacted to generic "Request denied".

#### Medium
- **Dead `StreamInspector` Field**: Unused struct field in `Proxy` would cause cross-request data leaks if reused. Removed field and initializer.

### Changed
- `clampOptions()` now unconditionally processes `num_predict`, `num_gpu`, and `num_thread` regardless of other fields present.
- All tarpit responses now use consistent `/api/chat` response format across all endpoint types.

## [0.9.2] — 2026-04-12

### Added
- **CI/CD Pipeline**: GitHub Actions workflow with `go vet`, `go build`, `go test -race`, fuzzing, and `gosec` SAST.
- **LICENSE**: MIT license file (was referenced in README but missing).
- **SECURITY.md**: Vulnerability disclosure policy with scope and response commitments.
- **Dockerfile**: Multi-stage build with `gcr.io/distroless` runtime image.
- **Test Coverage**: Unit tests for `queue`, `ratelimit`, `canary_validator`, and `tarpit` packages.
- **CHANGELOG.md**: This file.

### Fixed
- **Queue GC**: Prune worker no longer deletes active `PENDING` / `PROCESSING` rows during garbage collection. Prevents "ghost processing" crash loops when inference exceeds the 2-minute GC window.
- **Rate Limiter Memory Leak**: Client-specific `rate.Limiter` entries now carry `lastSeen` timestamps. A background eviction worker sweeps stale entries every 10 minutes (15-minute TTL), preventing unbounded memory growth from spoofed-IP DDoS.
- **Unicode Smuggling**: Expanded `sanitizeSquash()` from 4 to 13 invisible Unicode code points (ZWJ, directional marks, invisible math operators, line/paragraph separators). Switched from `strings.NewReplacer` to single-pass `strings.Map`. Closes keyword fragmentation attacks like `ba\u2060sh`.
- **Canary Stream Fragmentation**: Proxy now forces `stream=false` when HMAC canary maps are present in agentic tool-call requests. Prevents `ValidateStreamChunk` from missing fragmented tool names across NDJSON chunks.

### Removed
- 34 MB of accidentally tracked binaries (`llamaq`, `llamaq-linux`) and debug scratch files from git history.
- Empty `internal/adapters` package.

## [0.9.1] — 2026-04-09

### Added
- **Dual-LLM Air Gap**: Auto-maintainer now uses a Sanitizer/Coder pipeline to neutralize prompt injection from untrusted GitHub issues.
- **Automated SAST**: `gosec` integrated into the auto-maintainer CI loop.
- **Dead Man's Snitch**: Heartbeat ping to `hc-ping.com` for silent failure detection.
- **Self-Healing Queue Semaphores**: Atomic `int64` byte-bounded admission control (100 MB default), `PRAGMA wal_checkpoint(TRUNCATE)`, and `os.Stat`-backed counter resyncing.
- **Slowloris Tarpit**: Zero-compute byte-drip tarpit (1 byte/sec) replacing GPU-intensive model responses. Buffered channel FD semaphore (cap=5000). `http.Hijacker` integration for raw TCP control. 3-strike connection drop system.
- **E2E Test Scaffold**: `proxy_test.go` with mock Ollama server.
- **Fuzz Testing**: `FuzzStreamInspector` harness for `bufio.Scanner` safety validation.
- **Declarative Secret Management**: `infra/automaintainer/service.yaml` with GCP Secret Manager `secretKeyRef` bindings.

### Changed
- Tarpit fallback mode default changed from `static` to `static_slowloris`.
- `bufio.Scanner` buffer capped at 1 MB to prevent memory exhaustion from oversized streaming chunks.

## [0.9.0] — 2026-03-15

### Added
- Initial release of LlamaQ security gateway.
- 4-layer security pipeline: Prompt Inspector, Canary Injector, Stream Inspector, Canary Validator.
- Persistent SQLite WAL queue with crash recovery.
- Semantic tarpit with fake success responses.
- mTLS with auto-generated CA.
- Prometheus-compatible metrics endpoint.
- Telegram alerting with debounced dispatch.
- Structured JSON audit logging with SHA-256 prompt hashing.
- `systemd` service unit and Makefile installer.
