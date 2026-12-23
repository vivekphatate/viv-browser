# VIV Relay — Email Alias Backend Architecture (Optional / Decoupled)

> **Status:** `ARCHITECTURAL SPECIFICATION — DECOUPLED FROM BROWSER CORE`
> **Related ADR:** [ADR-0006](adr/ADR-0006-viv-relay-email-alias-backend.md)
> **Scope:** Server-side email alias provisioning, DNS authentication, zero-retention forwarding, reply masking, and abuse prevention.

---

## 1. Architectural Separation Principle

VIV Browser **does not** require VIV Relay to function. Zero browsing history, tabs, cookies, or `viv_vault` master keys are ever transmitted to the Relay backend. When a user explicitly enables VIV Relay, the browser interacts solely through a minimal, token-scoped HTTPS API to create, list, pause, or revoke aliases.

```mermaid
flowchart LR
    Ext["External Sender / Service"] -->|"SMTP + STARTTLS (MX)"| Ingress["SMTP Ingress Edge (Postfix / Stalwart / Rust MTA)"]
    Ingress --> Abuse["Anti-Abuse & Reputation Gate (SPF/DKIM/DMARC, Rate Limit, Spam Check)"]
    Abuse --> Router["Alias Router & Header Rewriter (In-Memory, Zero Body Retention)"]
    Router -->|"DKIM-Signed Relay SMTP"| Dest["User Real Inbox (External Provider)"]

    Browser["VIV Browser (Opt-In Token Only)"] <-->|"HTTPS REST API (Alias CRUD)"| API["VIV Relay Control API"]
    API <--> DB["Metadata DB (Encrypted Aliases + Hashed Dest Addr + Quotas)"]
    Router <-->|"Lookup Only (Read-Only)"| DB
    Router -->|"Bounce / FBL Queue"| Abuse
```

---

## 2. Domain Ownership & DNS Authentication

Every alias domain (e.g., `alias.vivmail.example` plus optional user-verified custom domains) **must** pass strict DNS configuration before accepting mail:

| Record | Purpose | Policy Target |
| :--- | :--- | :--- |
| **`MX`** | Direct inbound mail to redundant TLS-enabled ingress hosts | Priority 10 / 20 across two availability zones |
| **`SPF` (`TXT`)** | Authorize only VIV Relay egress IPs to send forwarded/reply mail | `v=spf1 ip4:... ip6:... -all` (strict hardfail) |
| **`DKIM` (`TXT`)** | Cryptographically sign outbound forwarded & reverse-alias messages | 2048-bit RSA or Ed25519; automated 90-day selector rotation |
| **`DMARC` (`TXT`)** | Protect alias domain from spoofing | `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=...` |
| **`MTA-STS` + `TLS-RPT`** | Enforce downgrade-resistant inbound/outbound TLS | `mode: enforce` once MX certs verified |
| **Reverse DNS (`PTR` / FCrDNS)** | Deliverability & anti-spam compliance for egress IPs | Matching forward & reverse hostnames on static clean IPs |

---

## 3. Mail Receiving & Zero-Retention Forwarding Pipeline

1. **Inbound SMTP Ingress:** Accepts mail strictly over TLS when supported; enforces hard message size caps (e.g., 10–25 MB) and per-IP connection throttling.
2. **Domain & Alias Verification:** Checks recipient alias exists and status is `ACTIVE` **before** `DATA` acceptance (rejects unknown/paused aliases with `550 5.1.1` / `450` to avoid backscatter spam!).
3. **Ephemeral In-Memory Processing:**
   - Validates sender SPF/DKIM/DMARC.
   - Rewrites `From:` (to preserve DMARC alignment during forwarding, e.g., `sender_at_example.com via alias@...`) and sets `Reply-To:` to an **HMAC-signed reverse-alias token** so the user can reply without exposing their real inbox.
   - Optional user toggle: strip known 1×1 tracking pixels and tracking query parameters from `text/html` parts in memory.
   - **Zero body persistence:** Message bodies are queued solely in RAM / encrypted ephemeral spool during transient retry windows (max TTL 24h) and purged immediately on `250 OK` relay handoff.
4. **Optional PGP Encryption Mode (Future):** If the user registers a public OpenPGP key, inbound payloads can be encrypted client-facing before forwarding so the destination mailbox provider cannot read them either.

---

## 4. Data Storage & Privacy Boundaries

| Stored Field | Protection | Retention |
| :--- | :--- | :--- |
| Alias string & label | Encrypted at rest (label client-encrypted) | Until deleted by user |
| Destination email address | Encrypted with envelope key (KMS/HSM); blind-indexed HMAC for quota checks | Until account deletion |
| Account Auth Credential | Passkey / Argon2id verifier + short-lived scoped API tokens | Active session |
| Per-alias aggregate counters | Numeric counters only (`forwarded_count`, `blocked_count`) | Rolling window |
| **Email body & attachments** | **Never stored at rest** | `0` seconds post-delivery |
| **Raw sender IP / full SMTP logs** | **Disabled** (only coarse anonymized error rates for ops) | Max 24–72h operational metrics |

### Honest Threat-Model Disclosure (Required in UI)
Users must be informed that **VIV Relay technically sees envelope metadata (`From`, `alias`, `destination`, timestamp) during live forwarding**. It hides a user's real address from *third-party websites*, not from the relay operator during active transit.

---

## 5. Abuse Prevention & Deliverability Controls

| Abuse Vector | Mandatory Defense |
| :--- | :--- |
| **Relay used as open spammer** | Replies restricted strictly to **pre-existing HMAC-verified sender threads**; no arbitrary cold outbound emails from alias addresses. |
| **Alias farming / bot signups** | Tiered per-account alias limits, creation rate limits, proof-of-work / human verification **only on suspicious signup bursts** (no invasive third-party trackers). |
| **Inbound spam bombing / DDoS** | Per-alias & per-sender token-bucket rate limits; automatic circuit-breaker pausing of flooded aliases with user notification. |
| **IP reputation poisoning** | Automated outbound spam scoring (Rspamd/SpamAssassin equivalent), dedicated egress IP pools separating forwarded vs. reply traffic, automated **ARF / Feedback Loop (FBL)** & hard-bounce suppression. |
| **Phishing via alias spoofing** | Strict `p=reject` DMARC + cryptographic sender verification banner (`Authentication-Results` preserved cleanly). |
| **Lawful Abuse / CSAM / Phishing Reports** | Dedicated monitored `abuse@` and `postmaster@` mailboxes per RFC 2142; fast alias suspension mechanism for verified abuse. |

---

## 6. Deployment Readiness Gate (Out of Scope for Browser Phase 0–3)

VIV Relay will **not** be deployed alongside early desktop browser builds until:
1. Dedicated domain + redundant clean egress IPs + DNS suite (`SPF`/`DKIM`/`DMARC`/`MTA-STS`) are verified.
2. Independent abuse-handling & privacy policy review completes.
3. Optional self-hosted deployment guide (`docker-compose` / minimal Rust MTA) is available for advanced users who prefer zero third-party trust.
