# `tests/` — Verification & Security Release Gates

No privacy or security feature ships without automated tests matching `docs/ARCHITECTURE.md` Section 10:
- `unit/`: C++ (`gtest`) & Rust (`cargo test`) unit suites + crypto KATs
- `integration/`: Mojo IPC boundary & container isolation tests
- `security/`: idle zero-telemetry packet capture, DNS/WebRTC/IPv6 leak tests, Tor kill-switch fail-closed test, prompt-injection corpus, live Windows sandbox/LPAC token inspection
- `fingerprinting/`: automated cross-site farbling entropy tests
- `e2e/`: Windows 11 primary & Windows 10 22H2 compat VM suites + update rollback drills
- `fuzz/`: `libFuzzer` / `cargo-fuzz` harnesses for IPC, sanitizer, and filter-list parsing
