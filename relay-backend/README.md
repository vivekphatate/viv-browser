# `relay-backend/` — Optional Decoupled `VIV Relay` Email Alias Service

Strictly separated from the desktop browser build (see [docs/EMAIL_ALIAS_BACKEND.md](../docs/EMAIL_ALIAS_BACKEND.md) and [ADR-0006](../docs/adr/ADR-0006-viv-relay-email-alias-backend.md)).

Scope when initiated:
- Domain ownership & DNS auth configs (`MX`, `SPF`, `DKIM`, `DMARC`, `MTA-STS`, `TLS-RPT`)
- Inbound SMTP ingress & ephemeral zero-retention forwarder
- HMAC reverse-alias reply masking
- Quotas, rate limits, bounce/FBL suppression & abuse-prevention controls

Do **not** couple browser builds or `viv_vault` master keys to this directory.
