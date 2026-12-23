# ADR-0006: Separate VIV Relay Email Alias Backend

- **Status:** `APPROVED (DECOUPLED SERVER ARCHITECTURE)`
- **Date:** 2026-12-23
- **Deciders:** VIV Browser Architecture Review

## Context

Email aliasing protects users' primary addresses from tracker correlation and breaches, but cannot be implemented purely inside a desktop browser client—it requires domain ownership, inbound SMTP, DNS email authentication, forwarding infrastructure, and anti-abuse controls.

## Decision

1. Architect **VIV Relay** as a **separate, independently deployed backend service** documented in [EMAIL_ALIAS_BACKEND.md](../EMAIL_ALIAS_BACKEND.md)—strictly decoupled from the Chromium browser core and `viv_vault`.
2. Require DNS ownership and authentication (**MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT**), zero-retention ephemeral forwarding, HMAC-authenticated reverse-alias reply masking, and rigorous anti-abuse controls (rate limits, quotas, bounce/FBL suppression, outbound spam scanning).
3. Restrict browser-to-Relay communication to a minimal, opt-in, token-scoped HTTPS API for alias creation/pause/delete only. Zero browsing history, tabs, or `viv_vault` master keys are shared with the Relay backend.
4. Clearly disclose the trust boundary: the relay operator technically observes envelope metadata (`From`/`To`/timestamps) during forwarding, even when message bodies are never stored at rest.

## Consequences

- **Positive:** Keeps browser attack surface clean and zero-telemetry by default; allows self-hosting or deferring Relay hosting until operational readiness.
- **Negative:** Adds ongoing email deliverability, IP reputation, abuse moderation, and operational compliance overhead outside the desktop browser build.

## Verification Criteria

- Browser works 100% identically with VIV Relay disabled/unconfigured.
- Dedicated backend threat model and abuse-prevention checklist completed before any public alias domain goes live.
