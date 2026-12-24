# `viv_demo` (`[DEMO ONLY — NOT FOR PRODUCTION]`)

Small standalone CLI walking through the three core Rust security services implemented so far:
1. **VIV Shield** (`viv_shield`): `Unavailable` before verified list load, Ed25519-signed list loading, real `ALLOW`/`BLOCK` decisions & counters, and fail-closed rejection on 1-byte tampering.
2. **VIV Vault** (`viv_vault`): Argon2id + XChaCha20-Poly1305 vault creation (using `UnsealedDevKeySealer` and demo entropy), exact-origin matching, fail-closed locking & wrong password rejection, `MaskedEntry` + redacted `Debug`, and password strength evaluation.
3. **VIV Sanitizer** (`viv_sanitizer`): HTML/DOM stripping (`<script>`, `display:none`, white-on-white `rgb(255, 255, 255)`, zero-width Unicode, prompt-injection cues) and numeric `SanitizationReport` counters.

## Run
```powershell
$env:CARGO_TARGET_DIR='C:\viv-build\cargo'
cargo run -p viv_demo -- --scenario all
# Or individually:
cargo run -p viv_demo -- --scenario shield
cargo run -p viv_demo -- --scenario vault
cargo run -p viv_demo -- --scenario sanitizer
```
