# Boressh Security Upgrade — Task List

## Phase 1: Core Security Infrastructure ✅
- [x] Add `ipnet`, `governor`, `subtle`, `chrono`, `nonzero_ext` dependencies to Cargo.toml
- [x] Create `src/security/mod.rs` — security module entry point
- [x] Create `src/security/ip_filter.rs` — IP allowlist/blocklist with CIDR support (10 tests)
- [x] Create `src/security/rate_limiter.rs` — per-IP token bucket rate limiting (3 tests)
- [x] Create `src/security/connection_guard.rs` — global + per-IP connection limiter with RAII (6 tests)
- [x] Create `src/security/audit.rs` — structured security audit logging (5 tests)

## Phase 2: Auth Hardening ✅
- [x] Upgrade `src/auth.rs` — constant-time comparison with `subtle` crate
- [x] Add brute-force protection — lockout after N failed auth attempts per IP (5 tests)
- [x] Per-connection HMAC challenge already prevents replay attacks

## Phase 3: Server Security Integration ✅
- [x] Integrate IP filtering in `server.rs` accept loop
- [x] Integrate rate limiting in `server.rs` connection handler
- [x] Integrate connection guard in `server.rs` (Semaphore + per-IP limit)
- [x] Add security audit logging to all auth events
- [ ] Add read/write timeouts on all connections (anti-slowloris) — config exists, needs enforcement

## Phase 4: Client Security (Future)
- [ ] Add TLS support via `tokio-rustls` (feature-gated)
- [ ] Restrict `--local-host` to loopback by default with opt-in for LAN
- [ ] Add server certificate validation

## Phase 5: CLI & Config ✅
- [x] Add `--allow-ip` / `--block-ip` CLI flags to server
- [x] Add `--max-connections` / `--max-per-ip` CLI flags to server
- [x] Add `--auth-failures-lockout` / `--auth-lockout-secs` CLI flags
- [x] Add `--audit-log` CLI flag for JSON audit file

## Phase 6: Tests ✅
- [x] Test IP allowlist/blocklist (10 tests)
- [x] Test rate limiting (3 tests)
- [x] Test connection limits (6 tests)
- [x] Test brute-force lockout (2 tests)
- [x] Test audit logging (5 tests)
- [x] Verify existing tests still pass (9 e2e + 2 integration + 1 doctest)

## Results
- **41 tests passing, 0 failures**
- **0 compilation errors**
- **0 warnings (lib), 1 minor clippy suggestion**
