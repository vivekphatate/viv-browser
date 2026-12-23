# VIV Browser — System Architecture & Technical Blueprint

![VIV Browser Brand Mark](C:/Users/user/.gemini/antigravity/brain/a80b874c-d418-4e90-a5d5-4d2eb6128d1f/.user_uploaded/media_1798035238308_cfd024d2.jpg)

| Document Field | Value |
| :--- | :--- |
| **Product** | VIV Browser (Desktop — **Windows 11 x64 Primary**; Windows 10 22H2 Compatibility Target) |
| **Status** | `APPROVED WITH REVISIONS — REV 1.1 (PHASE 0 ACTIVE)` |
| **Classification** | Architectural Decision Record & Engineering Master Plan |
| **Author Roles** | Principal Browser Architect · Senior Systems Engineer · Cybersecurity Architect · Product Designer |
| **Date** | December 2026 |
| **Implementation Policy** | **Phase 0 active** (repository scaffolding, ADRs, toolchain verification, build automation). Core engine code begins after Phase 0 exit gates pass. |

> [!IMPORTANT]
> **Non-Negotiable Engineering Tenets**
> 1. **No WebView Wrappers:** VIV will not embed WebView2, Electron, Tauri, or CEF as its foundation. True process isolation, network-stack interception, anti-fingerprinting, and sandbox hardening require direct control over the browser engine source tree.
> 2. **No Simulated Security:** Every privacy shield, leak protection, cryptographic vault, and isolation badge must be backed by real OS/engine enforcement and verifiable automated tests.
> 3. **Honest Anonymity Claims:** VIV will **not** claim Tor Browser-level anonymity. Anonymity requires network routing, engine-level fingerprint uniformity, *and* a large homogeneous user crowd. VIV's optional Tor mode provides **circuit-routed censorship circumvention and IP/metadata isolation**, explicitly documenting its threat-model boundaries versus Tor Browser.
> 4. **Zero Silent Telemetry:** All upstream telemetry, crash auto-uploads, RLZ tracking, Safe Browsing full-URL leakage, and cloud prediction hooks are disabled at compile time—not merely toggled off in UI settings.

---

## 1. Executive Feasibility Analysis

Building a production-grade, security-maintained desktop browser is one of the highest-complexity undertakings in client software engineering. Honest feasibility assessment requires separating **engineering feasibility** from **operational sustainability**.

### 1.1 Feasibility Verdict: **Conditionally Feasible (High Cost, Clear Path)**

| Dimension | Feasibility Rating | Ground Truth & Real-World Constraints |
| :--- | :--- | :--- |
| **Initial Proof-of-Concept Build** | High | Compiling a customized, de-googled Chromium build on Windows with brand assets and basic native patches is achievable in 4–8 weeks with proper hardware. |
| **Core Privacy & Content Blocking** | High | Integrating `adblock-rust` natively below the extension layer, stripping Google services, and enforcing strict HTTPS/partitioning are well-proven patterns (Brave/ungoogled-chromium). |
| **Long-Term Security Maintenance** | **Hard (Primary Bottleneck)** | Chromium ships a major milestone every ~4 weeks and high-priority security patches (including actively exploited zero-days) every 1–2 weeks. Falling even 2 weeks behind exposes users to known exploits. Requires automated CI rebase pipelines and dedicated engineering bandwidth. |
| **Windows Target Support** | **Primary:** Windows 11 x64 (23H2/24H2+). **Compatibility Target:** Windows 10 22H2 x64 (separately tested; see OS-support limits below: Windows 10 mainstream EOS / ESU status, absence of native Mica backdrop, reduced hardware-enforced security features on older CPUs). |
| **Windows Infrastructure & Trust** | **High (Split Topology Required).** Current dev laptop (16 GB RAM, 256 GB SSD, **~40.6 GB free NTFS**) **cannot** host a full Chromium checkout/build (`100+ GB` required). Local laptop handles repo/docs/Rust/WebUI/patch authoring; dedicated NVMe workstation or cloud CI runners (64+ GB RAM, 500 GB+ NVMe) handle Chromium compilation, linking, PGO, and release signing (**Azure Trusted Signing** or HSM-backed EV cert) + Omaha-compatible auto-updater. |
| **DRM Media (Netflix, Disney+, Spotify)** | **Deferred (Gated on Commercial Milestone).** Google charges **\$0** in royalty fees for Widevine CDM, *but* requires passing strict legal entity vetting and robustness audits. Widevine stays **explicitly deferred** until licensing and commercial requirements are satisfied. |
| **Tor Network Mode (Arti)** | **Conditionally Feasible (API Gate Required).** Arti provides a memory-safe Rust foundation, *but* exact APIs, pluggable transports/bridges, v3 onion support, Windows footprint, and stream isolation flags must be verified in a dedicated **Phase 4 Pre-Implementation Gate** before committing to full integration. |
| **Tor Browser-Parity Anonymity** | **Not Feasible on Chromium** | Tor Browser relies on Firefox ESR's patch set (`tor-browser-build`), standardized window letterboxing, exact API suppression, and a globally uniform crowd. A Chromium fork cannot trivially claim equivalence. |
| **Local-First AI Assistant** | High | Running quantized small language models (SLMs) locally via ONNX Runtime (DirectML / CPU) or `llama.cpp` inside a zero-network sandboxed utility process is technically solid on modern Windows 10/11 hardware. |

### 1.2 Minimum Resource Reality Check

| Team Tier | Sustainable Scope | Estimated Build/Infra Cost (Monthly) |
| :--- | :--- | :--- |
| **Solo Developer / Indie** | Prototype, UI/UX shell, core patches, manual delayed builds. *Not safe to market as a daily-driver security browser without SLA support.* | \$150 – \$500 (signing, update CDN, occasional cloud build VMs) |
| **Seed Team (3–5 Engineers)** | Production Windows beta, automated rebase CI, weekly/zero-day security builds, native Shields, Ghost containers, local AI MVP. | \$2,000 – \$6,000 (dedicated NVMe CI runners, `sccache`/remote exec, CDN, Azure Trusted Signing) |
| **Full Browser Org (10+ Engineers)** | Full Chrome/Edge-class reliability, Widevine partnership, external security audits, cross-platform expansion, independent filter/AI teams. | \$15,000+ infra (excluding salaries) |

---

## 2. Browser Engine Evaluation & Comparison

### 2.1 Candidate Engines Evaluated

1. **Chromium (Forked via `brave-core`-style Override Architecture)**
   - Same open-source foundation powering Chrome, Brave, Microsoft Edge, Vivaldi, and Arc.
   - Multi-process architecture with Site Isolation, Mojo IPC, and Windows AppContainer / **LPAC** (Less Privileged AppContainer) sandboxing.
2. **Firefox / Gecko (ESR Branch)**
   - Powers Firefox, LibreWolf, Floorp, and Zen Browser.
   - Independent rendering/JS engine (Gecko + SpiderMonkey + Stylo/WebRender in Rust).
3. **Tor Browser / Mullvad Browser (`tor-browser-build` on Firefox ESR)**
   - Heavily patched Gecko ESR managed by the Tor Project with reproducible Linux-hosted cross-compilation pipelines (MinGW-w64 / LLVM / Rust).
4. **Explicitly Rejected Foundations**
   - **WebView2 / CEF / Electron:** Cannot modify core Blink/Network Service internals, cannot strip upstream telemetry cleanly, cannot enforce custom site isolation or true native fingerprinting defenses, and inherit upstream limitations.
   - **Servo / Ladybird:** Architecturally exciting, but neither offers production-grade web compatibility, security maturity, Windows sandboxing parity, or extension ecosystems required for a daily-driver browser in 2026.

### 2.2 Detailed Architectural Comparison Matrix

| Evaluation Criterion | **Chromium (Hardened Fork)** | **Firefox / Gecko (ESR Fork)** | **Tor / Mullvad Browser Base** |
| :--- | :--- | :--- | :--- |
| **Windows Sandbox Maturity** | **Best-in-Class.** Mature Site Isolation + LPAC AppContainer for Network Service, GPU, and utility processes. | Strong (`win32k` lockdown, Content Process sandbox), historically slightly behind Chromium on strict per-site process isolation (Fission is solid but younger). | Inherits Gecko ESR sandbox; trades some performance/features (e.g., JIT toggles via Security Levels) for attack-surface reduction. |
| **Web Compatibility & Speed** | **~99.9%** (de facto web target). Industry-leading V8 JS, WebGPU, PWA, and media support. | Good (~96–98%), occasional regressions on Google/Chromium-targeted enterprise apps & WebGPU. | Intentionally breaks sites via anti-fingerprinting caps, disabled WebGL/JS tiers, and forced letterboxing. |
| **Extension Ecosystem** | Chrome Web Store + MV3 (**and** native Rust Shields bypasses DNR limits; optional MV2 patch retention). | Full MV2 + MV3 support (`webRequestBlocking` preserved), Firefox Add-ons (AMO). | Limited curated set (NoScript, uBlock Origin); users discouraged from installing extras (breaks uniformity). |
| **Anti-Fingerprinting Baseline** | Good when extended (Brave-style farbling, screen/audio/canvas noise, storage partitioning). Requires active patching. | Strong (`resistFingerprinting` / RFP built in), better baseline defaults than stock Chromium. | **Best-in-Class** (standardized UA, timezone UTC, letterboxing, font allowlist, WebGL/API blocking). |
| **Privacy / De-Googling Effort** | High (must strip Google APIs, telemetry, RLZ, Safe Browsing calls, Chrome Sync, autofill clouds). Well-documented via `ungoogled-chromium` & Brave. | Medium (smaller telemetry surface; Mozilla accounts/Pocket/telemetry easy to disable via policies/prefs). | Already maximally hardened; minimal telemetry. |
| **Tor Integration Readiness** | Moderate (Brave integrates Tor via separate daemon + isolated profile, *not* Tor-Browser anonymity parity). | Moderate (can pair with `tor` or `Arti` via proxy + FPI). | **Native** (Tor daemon + Tor Launcher + onion routing built in; Mullvad strips Tor for VPN use). |
| **Windows Build Toolchain** | Native Windows 10/11 (MSVC + Clang/LLVM + Ninja + GN + Python). Very heavy (~100+ GB disk, 16–64+ GB RAM). | Native Windows (`mozbuild` + MSVC + Rust/Cargo + Node.js). Lighter than Chromium, still substantial. | Linux-hosted deterministic cross-compilation (`tor-browser-build` + containers + MinGW/Clang). Complex onboarding. |
| **Rebase & Maintenance Pain** | **High.** 4-week major cycles; mitigated heavily by `chromium_src` shadowing + minimal `.patch` policy. | **Low–Medium.** ESR branch updates every ~4–5 weeks with minimal breaking API churn for ~1 year. | **Low** if tracking Tor/Mullvad tags directly; **Very High** if adding heavy UI/AI divergence. |
| **Primary License** | **BSD-3-Clause** (permissive; ideal for hybrid/proprietary original modules). | **MPL-2.0** (weak file-level copyleft; modified MPL files must remain open). | **MPL-2.0** + BSD/MIT (`tor`/`Arti`). |
| **Product Fit (Edge/Chrome/Brave/Tor blend)** | **Excellent.** Enables Edge-class Windows UX/perf, Brave-class native Shields, Chrome extension/web compatibility, and isolated Tor mode. | Good for privacy purists, weaker for mainstream Windows productivity/Edge-style UX & WebGPU/AI convergence. | Poor for a general-purpose daily browser with AI, productivity tabs, and rich web apps. |

---

## 3. Recommended Foundation & Technology Decisions

### 3.1 Final Recommendation: **Hardened Chromium Fork + Out-of-Process Rust Services**

VIV Browser will be built on **Chromium (Stable Track)** using **Brave's three-tier modification discipline** (`src/viv/` → `chromium_src/` → minimal `patches/`), paired with **memory-safe Rust service modules** integrated via Mojo IPC.

#### Why Chromium Wins for Long-Term Security & Maintainability
1. **Superior Exploit Mitigation on Windows:** Chromium's defense-in-depth architecture—strict Site Isolation, PartitionAlloc, MiraclePtr/BackupRefPtr, V8 Ubercage, and Windows **LPAC AppContainer** sandboxing—remains the gold standard against drive-by browser exploitation.
2. **Permissive Core Licensing (`BSD-3-Clause`):** Allows VIV to selectively open-source core privacy/security modules (recommended for user trust!) while retaining flexibility over proprietary brand, cloud relay, or commercial enterprise services.
3. **Proven Override Architecture (`chromium_src`):** Shadowing headers/sources avoids fragile line-shift conflicts during 4-week Chromium milestone upgrades, dramatically reducing rebase costs compared to raw patch-forking (`ungoogled-chromium` style).
4. **Native Shields Bypass MV3 Limits:** By embedding `adblock-rust` directly inside the C++/Rust browser layer (below the extension system), VIV retains full cosmetic, scriptlet, and dynamic filtering with zero Manifest V3 DNR rule caps.
5. **Best-in-Class Windows 10/11 Integration:** Direct access to Windows Views/Skia/DirectComposition enables crisp hardware-accelerated rendering, native Mica/Acrylic backdrops (Windows 11), Snap Layouts, and vertical tab/split-view workspaces matching Microsoft Edge's polish.

#### When Would We Reconsider Gecko/Mullvad?
If VIV's primary mission pivots from *"next-gen daily-driver browser combining Brave/Chrome/Edge/Tor concepts"* to *"pure anonymity workstation solely for high-risk journalists/activists"*, **forking Mullvad Browser / Tor Browser ESR** would immediately supersede Chromium.

### 3.2 Core Technology Stack Decisions

| Layer | Technology Choice | Rationale |
| :--- | :--- | :--- |
| **Browser Engine** | **Chromium Stable** (pinned N-0 release tags) | Maximum security parity, web compatibility, Site Isolation, Windows LPAC support. |
| **Modification Pattern** | `src/viv` → `chromium_src` → `patches/` | Minimizes upstream rebase friction; strictly caps direct `.patch` edits to `< 150` maintained files. |
| **Browser Shell UI** | **Chromium Views (C++)** + **WebUI (TypeScript/Lit or React/Vite)** for internal pages (`viv://settings`, `viv://vault`, `viv://shield`, `viv://ai`) | Native Views gives zero-jank frame chrome, Windows 11 Mica/Snap Layouts, and full privilege separation; sandboxed WebUI handles rich dashboards cleanly via typed Mojo WebUI bindings. |
| **Content Filtering Engine** | **`adblock-rust` (MPL-2.0)** | Battle-tested Rust engine compatible with EasyList, uBlock Origin syntax, cosmetic rules, and scriptlets. Compiled statically or as utility service. |
| **Tor Network Mode** | **Arti (MIT / Apache-2.0)** in isolated utility process | Tor Project's official memory-safe Rust Tor implementation. Isolated behind strict circuit policies and ephemeral partitions. *Fallback option:* pinned `tor` C binary only if bridge/pluggable-transport parity requires it during Phase 4. |
| **Local AI Runtime** | **ONNX Runtime (DirectML + CPU fallback)** & optional **`llama.cpp` backend** | Runs quantized SLMs (e.g., 1B–4B parameter class) completely offline on Windows GPUs/NPUs/CPUs. No external API calls by default. |
| **Cryptographic Vault** | **Rust (`ring` / `argon2` / `chacha20poly1305` / Windows CNG & DPAPI/TPM 2.0 via `windows-rs`)** | Memory-safe cryptographic operations; hardware-bound key sealing using Windows Hello / TPM 2.0 where available, with portable zero-knowledge passphrase derivation. |
| **IPC Layer** | **Mojo IPC (`.mojom` IDL)** | Chromium's native typed, audited IPC fabric with built-in serialization validation and handle brokerage. |
| **Build & Package Tooling** | **GN + Ninja + Clang/LLVM + `depot_tools` + Cargo (Rust)** | Standard Chromium toolchain; add `sccache` / remote caching to cut incremental builds from hours to minutes. |
| **Auto-Updater & Signing** | **Chromium Updater (Omaha 4 protocol)** + **Azure Trusted Signing** (or EV HSM) | Silent differential (delta) patching, Ed25519/CRX3 payload verification, automatic rollback on crash-loop, and Windows trust chain compliance. |

---

## 4. Original VIV Technologies & Feature Implementation Strategy

Every headline feature is backed by a concrete engine-level mechanism—no mock badges, no placeholder toggles.

| Feature Module | Inspiration | Concrete Implementation Strategy | What We Refuse to Fake |
| :--- | :--- | :--- | :--- |
| **1. VIV Shield** *(Native Ad, Tracker & Fingerprinting Defense)* | Brave Shields | Integrates `adblock-rust` directly in the Browser/Network interception path (`URLLoaderThrottle` + cosmetic injection via Blink content-world scriptlet runner). Implements **deterministic session-seeded farbling** (Canvas `toDataURL`/`getImageData`, WebGL readback, AudioContext, Navigator hardware hints) keyed per `(eTLD+1, session_nonce)` so values remain stable within a session but unlinkable across sites. | Never reports "blocked" counters unless `URLLoaderThrottle` actually aborted/redirected the request or injected a verified cosmetic/scriptlet rule. |
| **2. VIV Vault** *(Zero-Knowledge Secrets & Passkeys)* | Chrome/Edge Password Manager + Bitwarden | Dedicated Rust cryptographic service (`viv_vault`) implementing Argon2id KDF + XChaCha20-Poly1305 authenticated encryption at rest. Root key optionally sealed via **Windows TPM 2.0 / DPAPI + Windows Hello** biometric gate. Built-in WebAuthn/FIDO2 authenticator bridge and encrypted local autofill (never auto-fills cross-origin iframes without explicit gesture). | No plaintext SQLite fallbacks, no cloud key escrow. Master key zeroized from memory on lock/idle timeout. |
| **3. VIV Ghost** *(Compartmentalized Workspaces & Ephemeral Tabs)* | Edge Workspaces + Firefox Multi-Account Containers | Extends Chromium's `StoragePartition` / `BrowserContext` keying with a **Container ID** tuple `(profile_id, container_id)`. Cookies, IndexedDB, localStorage, HTTP cache, service workers, HSTS state, and TLS session tickets are strictly partitioned per container. Ephemeral ("Burn-on-Close") tabs run solely in memory-backed `StoragePartition`s and trigger secure memory purge on tab close. | Never shares the HTTP cache or DNS prefetch pool across containers. |
| **4. VIV Conduit (Tor Mode)** *(Isolated Onion Routing)* | Tor Browser / Brave Private w/ Tor | Runs **Arti** in a dedicated OS-isolated utility process bound to a random ephemeral loopback port with per-window authentication token (SOCKS5 auth). **Mandatory Phase 4 Gate:** verify exact Arti crate APIs, stream isolation behavior, bridge/PT readiness, Windows build stability, and bootstrap latency before locking implementation. Opens a **dedicated incognito `BrowserContext`** forced through `--proxy-server` with **fail-closed firewall rules** (`DIRECT` fallback forbidden). Blocks WebRTC UDP candidates, disables system DNS resolver, enforces `.onion` resolution strictly inside Arti, disables speculative prefetch/preconnect, and offers "New Identity / Rotate Circuit". | **Explicit Disclaimer in UI:** Displays an honest notice explaining that Tor mode routes traffic through Tor and blocks leaks, *but* does not guarantee anonymity parity with Tor Browser for high-risk adversaries. |
| **5. VIV Lens (Local-First AI)** *(Private Summarizer, Security Explainer, Tab Orchestrator)* | Edge Copilot + Brave Leo | Executes inside a **dedicated Zero-Network sandboxed utility process** (`viv_ai_service`). Page context is extracted as sanitized plain text (DOM scripts/hidden prompt-injection CSS stripped by a dedicated Rust parser) and passed over Mojo to the local runtime (ONNX Runtime DirectML / CPU fallback; optional `llama.cpp` later). **Zero outbound internet capability** enforced by Windows AppContainer policy (no `internetClient` SID). Optional opt-in BYO-Endpoint / Oblivious-Proxy cloud mode strictly requires explicit per-query user approval and strips PII/cookies/headers. | Never silently sends page DOM or browsing history to a remote server. Never grants AI direct action privileges (navigation, downloads, form submit, vault access) without explicit human confirmation dialog. |
| **6. VIV Ledger** *(Live Privacy & Security Posture Inspector)* | Brave + Edge DevTools | Append-only ring buffer in the Browser Process recording every blocked request, tracker domain, TLS version/cipher, third-party cookie attempt, fingerprinting API access, and redirect strip event per tab. Exposed read-only via Mojo to `viv://shield` / Toolbar popover. Calculates an **objective, open-formula Risk Posture Grade** (no opaque AI black-box score). | Zero synthetic scores; every point deduction maps directly to a logged, inspectable browser event. |
| **7. VIV Zero** *(Compile-Time De-Googling & Leak Hardening)* | `ungoogled-chromium` | Build-time GN flags + surgical `chromium_src` overrides disabling: Chrome Metrics/UMA, RLZ, Google Update, Chrome Sync servers, Google Safe Browsing real-time URL lookups (replaced by opt-in local prefix-list Bloom filter updates fetched over anonymized relay or disabled), Translate/Spellcheck cloud endpoints, Captive Portal probes, and Domain Reliability pings. | Never relies on "default off" settings that could silently revert after an update. |
| **8. VIV Relay (Email Aliases — Optional Backend)** | Firefox Relay / Proton Pass | **Separate server-side architecture** decoupled from the browser core (see `docs/EMAIL_ALIAS_BACKEND.md`). Handles owned alias domains (MX, SPF, DKIM, DMARC, MTA-STS), inbound SMTP ingress, ephemeral zero-retention forwarding with HMAC reverse-alias reply masking, optional tracking-pixel stripping, and strict anti-abuse controls (quotas, bounce/FBL handling, outbound spam suppression). Browser calls only a minimal token-scoped REST/HTTPS API—zero Vault master-key or browsing-history sharing. | Never stores cleartext email bodies at rest; never markets server-relayed email aliases as anonymous or untraceable to the relay operator. |

### 4.1 Visual & Product Design Direction (Windows 10/11)

Drawing directly from the uploaded **VIV Brand Mark** (faceted titanium-slate `V` geometry with restrained cyan-teal rim illumination on deep obsidian):
- **Design Language:** *"Obsidian Precision"* — dark-first default (with crisp high-contrast light mode option) using layered slate surfaces (`#0B0F14` base, `#121821` elevated chrome, `#1B2430` active controls), hairline translucent borders, and sharp cyan-teal (`#2DD4EC` / `#0EA5B7`) focus/trust accents reserved strictly for **security states, active focus, and primary CTAs** (avoiding noisy neon clutter).
- **Windows 11 Native Harmony:** Hardware-accelerated Mica backdrop for window frame chrome, rounded Snap Layouts compatibility, toggleable **Vertical Tabs + Workspaces rail** (Edge strength), **minimal command omnibox** with integrated Shield/Ledger status pill, and **Split-Screen Tab View** (two isolated renderers side-by-side inside a single window).
- **Visual Security Semantics:**
  - Cyan-Slate: Standard hardened browsing (Shields Active).
  - Amber: Reduced protection / user-allowed exception / untrusted cert override.
  - Deep Violet/Indigo: **VIV Conduit (Tor Mode)** active window frame (distinct unmistakable visual cue so users never confuse normal vs. Tor tabs).
  - Crimson: Hard security block (phishing list match, blocked WebRTC leak attempt, download quarantined).

---

## 5. Modular Process Architecture & IPC Communication

### 5.0 Logical Layer Stack (Conceptual Overview)

```text
                       VIV BROWSER
                            |
                     VIV Native Shell
                            |
                     C++ Browser Core
                            |
                     Chromium Engine
                            |
                 Mojo IPC Communication
                            |
           +----------------+----------------+
           |                |                |
       VIV SHIELD       VIV GHOST        VIV LEDGER
       Ad Blocking      Containers       Privacy Events
           |                |                |
           +----------------+----------------+
                            |
                      Rust Services
                            |
           +----------------+----------------+
           |                |                |
       VIV VAULT        VIV CONDUIT       VIV AI
       Credentials      Tor (Arti)        Local ONNX
           |                |                |
           +----------------+----------------+
                            |
                    VIV SECURITY LAYER
                            |
                 Windows OS Sandboxing
         (Win11 Primary / Win10 22H2 Compat)

   [ Optional External Boundary ] ---> VIV RELAY (Email Aliases Backend)
```

### 5.1 Multi-Process Sandbox Architecture

```mermaid
flowchart TB
    subgraph OS["Windows 10 / 11 Kernel & Security Primitives"]
        direction TB
        subgraph Broker["Browser Broker Process (Unsandboxed, Medium Integrity)"]
            UI["VIV Native Shell UI (Views + Mica)"]
            Tabs["Tab / Workspace / Container Manager"]
            Policy["Central Security & Policy Engine"]
            Ledger["VIV Ledger (In-Memory Audit Ring)"]
            Updater["Omaha-Compat Update Client"]
        end

        subgraph Renderers["Sandboxed Renderer Processes (AppContainer / Low Integrity, Site Isolation)"]
            R1["Tab Renderer A (Origin X)"]
            R2["Tab Renderer B (Origin Y)"]
            R3["Internal WebUI (viv://settings, viv://vault)"]
            R4["Conduit Tor Renderer (Ephemeral Partition)"]
        end

        subgraph GPU["GPU Utility Process (Restricted Token)"]
            Skia["Skia / DirectComposition / WebGPU"]
        end

        subgraph Net["Network Service Process (Windows LPAC AppContainer)"]
            HTTP["Chromium Net Stack + DoH"]
            ShieldFilter["VIV Shield (adblock-rust Engine)"]
        end

        subgraph VivServices["VIV Isolated Native Utility Services (Rust)"]
            Vault["viv_vault (Zero-Net, Restricted Token, TPM/CNG)"]
            AI["viv_ai (Zero-Net AppContainer, ONNX / DirectML)"]
            Tor["viv_conduit (Arti Tor Daemon, Dedicated Net Cap Only)"]
            Sanitizer["viv_sanitizer (Zero-Net, Untrusted DOM/Text Parser)"]
        end
    end

    UI <-->|"In-Process C++ / Mojo"| Policy
    R1 <-->|"Mojo IPC (Site-Locked)"| Broker
    R2 <-->|"Mojo IPC (Site-Locked)"| Broker
    R3 <-->|"WebUI Mojo Bindings (Privileged Origin)"| Broker
    R4 <-->|"Mojo IPC (Fail-Closed Tor Flag)"| Broker

    Broker <-->|"Mojo IPC"| GPU
    Broker <-->|"Mojo IPC"| Net
    R1 -.->|"Proxied URLLoader (Mojo)"| Net
    R4 -.->|"Forced SOCKS5 Auth Pipe (No Direct)"| Tor

    Broker <-->|"Mojo: viv.vault.VaultService"| Vault
    Broker <-->|"Mojo: viv.ai.LensService"| AI
    Broker <-->|"Mojo: viv.sanitizer.ExtractService"| Sanitizer
    Broker <-->|"Mojo: viv.conduit.TorControlService"| Tor
    Net -->|"Filtered Events (Read-Only)"| Ledger
```

### 5.2 Core Trust Boundaries & Privilege Matrix

| Process | OS Sandbox / Token | Network Access | Filesystem Access | Can Read Renderer RAM? | Primary Threat Mitigated |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Browser Broker** | Medium Integrity (Unsandboxed) | None directly (delegates to Network Service) | Profile dir, Settings, Ledger | Yes (broker only) | Keeps untrusted parsing out of privileged process. |
| **Web Renderers** | Windows Restricted Token + Low Integrity + Job Object + **Strict Site Isolation** | **Zero** (must request via Network Service Mojo) | **Zero** | No (per-origin isolated) | RCE in Blink/V8 cannot steal cookies, files, or cross-origin tabs. |
| **Network Service** | **Windows LPAC AppContainer** | Internet sockets (filtered by Shield) | Cache/cookies dir only (brokered handles) | No | Memory bug in TLS/HTTP3 parser cannot escape to user profile. |
| **GPU Process** | Restricted Token / AppContainer | **Zero** | Shader cache handle only | No | Malicious WebGL/WebGPU shader exploit containment. |
| **`viv_vault` (Rust)** | Restricted Token + Low-Surface Job + Memory Lock (`VirtualLock`) | **Zero** | Encrypted vault file handle only (broker-passed) | No | Even a compromised renderer or network stack cannot read credentials. |
| **`viv_ai` (Rust/ONNX)** | **Zero-Net AppContainer** (no `internetClient`) | **Zero** (unless user enables separate brokered proxy) | Read-only model weights handle only | No | Eliminates silent AI data exfiltration; limits prompt-injection blast radius. |
| **`viv_sanitizer` (Rust)** | **Zero-Net AppContainer** | **Zero** | **Zero** | No | Isolates untrusted HTML/PDF/DOM parsing before feeding data to AI or Vault. |
| **`viv_conduit` (Arti)** | Restricted Token + Loopback-Only Server + Outbound Tor Relays | Outbound TCP only (no local LAN/RFC1918) | Ephemeral Tor guard/cache dir only | No | Prevents clearnet IP/DNS leaks; memory-safe Rust eliminates classic C memory bugs. |

### 5.3 Concrete Mojo IPC Contract Definitions

All cross-process calls use strongly typed **`.mojom` interfaces** audited in code review, with strict size bounds and origin checks enforced **inside the Broker** (never trusting renderer-supplied origins).

| Interface (`.mojom`) | Caller → Callee | Key Methods & Invariants |
| :--- | :--- | :--- |
| `viv.shield.ShieldEngine` | Browser / NetService → `adblock-rust` | `ShouldBlockRequest(UrlRequestMeta) → BlockDecision`; `GetCosmeticRules(origin, url) → CosmeticBundle`; `UpdateFilterLists(signed_blob_handle) → UpdateStatus`. *Invariant:* Rejects unsigned or oversized filter blobs. |
| `viv.privacy.LedgerObserver` | NetService / Blink Hooks → Broker | `RecordEvent(tab_id, EventType, blocked_url, rule_id)`. *Invariant:* One-way async fire-and-forget into fixed ring buffer; cannot stall navigation. |
| `viv.vault.VaultService` | Broker (WebAuthn/Autofill/WebUI) → `viv_vault` | `Unlock(auth_proof) → SessionState`; `GetCredentialsForOrigin(verified_origin) → array<MaskedEntry>`; `RevealSecret(entry_id, user_gesture_token) → SecretBytes`; `Lock()`. *Invariant:* `verified_origin` is derived by the Broker from the active committed `RenderFrameHost`, **never** accepted from renderer IPC payload. |
| `viv.ai.LensService` | Broker → `viv_ai` | `LoadModel(readonly_file_handle, BackendType) → ModelInfo`; `RunInference(SanitizedPrompt, CancellationToken) → stream<TokenChunk>`; `Abort()`. *Invariant:* Input is pre-sanitized by `viv_sanitizer`; output tokens are rendered strictly as escaped plain text/markdown—**zero HTML/JS execution** and **zero tool-calling privileges** in MVP. |
| `viv.conduit.TorControl` | Broker → `viv_conduit` (Arti) | `Start(ephemeral_auth_token) → SocksEndpoint`; `NewCircuit(window_isolation_key) → bool`; `GetBootstrapProgress() → ProgressState`; `Shutdown()`. *Invariant:* Every Tor tab context uses an isolated SOCKS5 username/password pair to enforce **stream isolation** across sites (matching Tor's isolation principle). |
| `viv.container.PartitionService` | Shell UI → Broker | `CreateContainer(label, color, is_ephemeral) → ContainerId`; `WipeContainer(ContainerId) → bool`. *Invariant:* Ephemeral wipe deletes partition storage, closes all attached tabs, and clears in-memory caches atomically. |

### 5.4 Sequence Flow: Private Page Load & Local AI Summary (Zero-Leak Path)

```mermaid
sequenceDiagram
    actor User
    participant UI as VIV Browser Broker
    participant Net as Network Service (LPAC)
    participant Shield as VIV Shield (adblock-rust)
    participant Ren as Tab Renderer (Site-Isolated)
    participant San as viv_sanitizer (Zero-Net)
    participant AI as viv_ai (Zero-Net AppContainer)

    User->>UI: Navigate to https://example.com/article
    UI->>Net: BeginNavigation (Container StoragePartition)
    Net->>Shield: ShouldBlockRequest(url, first_party, resource_type)
    Shield-->>Net: Allow (3P tracker blocked, logged to Ledger)
    Net-->>Ren: Stream filtered HTML/CSS/JS response
    Ren-->>UI: Frame committed + Cosmetic rules applied

    User->>UI: Click "Summarize Page (Local AI)"
    UI->>Ren: Extract raw visible DOM snapshot (Read-only)
    Ren-->>UI: Raw DOM text + structure
    UI->>San: Strip hidden text, scripts, zero-width chars, prompt-injection cues
    San-->>UI: SanitizedPlainText (bounded max tokens)
    UI->>AI: RunInference(SanitizedPlainText, user_prompt)
    Note over AI: Windows AppContainer denies all network sockets
    AI-->>UI: Streamed plain-text summary tokens
    UI-->>User: Render summary in isolated sidebar (escaped Markdown)
```

---

## 6. Dependencies, Licensing & Update Governance

### 6.1 Software Bill of Materials (SBOM) & Licensing Matrix

| Component | Source / Upstream | License | Copyleft Impact | Governance Action |
| :--- | :--- | :--- | :--- | :--- |
| **Chromium Core** | `chromium/chromium` (Stable) | BSD-3-Clause (+ bundled MIT/Apache/LGPL/MPL libs) | Permissive core; LGPL media/FFmpeg dynamic linking rules apply | Run automated license scan (`//tools/licenses/licenses.py`) on every release; ship `chrome://credits` (`viv://credits`) notices. |
| **`adblock-rust`** | `brave/adblock-rust` | **MPL-2.0** | File-level weak copyleft | Any modified files inside `adblock-rust` must stay open-source; linking into VIV is cleanly permitted. |
| **Arti (Tor Client)** | `tpo/core/arti` | **MIT OR Apache-2.0** | Permissive | Retain copyright/license attribution notices in `viv://credits`. |
| **ONNX Runtime** | `microsoft/onnxruntime` | **MIT** | Permissive | Bundle DirectML (`Microsoft.AI.DirectML`) redistributable under Microsoft redist terms. |
| **`llama.cpp` (optional)** | `ggerganov/llama.cpp` | **MIT** | Permissive | Verify any quantized model weights shipped/downloaded separately (e.g., Apache-2.0 / Llama Community / Gemma terms). |
| **Crypto Crates** (`ring`, `argon2`, `chacha20poly1305`) | crates.io | **ISC / MIT / Apache-2.0** | Permissive | Pin exact versions via `Cargo.lock`; run `cargo audit` & `cargo deny` in CI. |
| **Filter Lists** (EasyList, uBlock Assets) | Community Maintainers | **GPL-3.0 / CC-BY-SA-3.0** | Data/list copyleft | Attribute all filter list authors visibly; serve unaltered signed list bundles or publish any VIV modifications. |
| **Proprietary codecs (H.264/AAC)** | Patent pool implications | Commercial patents (separate from OSS license) | **Legal Risk** | Initially default to royalty-free codecs (AV1, VP9, Opus) + OS Media Foundation hardware decode where legally permissible; consult IP counsel before enabling bundled software H.264/AAC builds commercially. |
| **Widevine CDM** | Google LLC | **Proprietary (Restricted)** | Cannot redistribute without signed agreement | **Explicitly Deferred** until licensing and commercial requirements are satisfied. Zero unofficial extraction hacks allowed. |

### 6.2 Upstream Update & Security Patching Responsibilities

| Track / Artifact | Upstream Cadence | VIV SLA Target | Owner / Automation |
| :--- | :--- | :--- | :--- |
| **Chromium Zero-Day / Critical CVE** (CISA KEV / P0) | As released (days to 1 week) | **≤ 72 hours** (automated emergency rebuild & staged rollout) | CI Rebase Bot + Security Lead |
| **Chromium Stable Security Refresh** | Bi-weekly minor bump | **≤ 5 business days** | Release Engineering |
| **Chromium Major Milestone** (M+1) | Every ~4 weeks | **≤ 10 business days** (staged: Nightly → Beta → Stable 10%→50%→100%) | Core Platform Team |
| **Rust Dependencies & Arti** | Monthly / Advisory | **≤ 7 days** for CVSS ≥ 7.0 (`cargo audit` gate) | Security Engineering |
| **Filter Lists (`adblock-rust`)** | Daily | Daily signed delta bundle (Ed25519 verified over HTTPS) | Automated CDN Pipeline |
| **AI Runtime & Model Manifests** | Quarterly / Advisory | SHA-256 pinned manifests; manual signed bump | AI Systems Lead |
| **Windows Code Signing Cert** | Annual / Azure Managed | Automated HSM / Azure Trusted Signing inside air-gapped release runner | Release Engineering |

> [!WARNING]
> **SmartScreen Reputation Trap:** Switching signing certificates or Azure Trusted Signing intermediate CAs resets Windows Defender SmartScreen reputation, triggering `"Windows protected your PC"` warnings on fresh installs. Maintain a single stable publisher identity and build reputation gradually via Beta/Insiders channels before major launches.

---

## 7. Project Directory Structure

Following the battle-tested **overlay monorepo pattern** (similar to `brave-browser` / `brave-core`), Chromium itself is checked out as an external dependency at build time inside `engine/src/`, while VIV maintains **only** clean, reviewable source, overrides, Rust services, and minimal patches.

```text
viv-browser/
├── README.md
├── LICENSE                          # Project license (MPL-2.0 or BSD-3-Clause per module)
├── Cargo.toml                       # Workspace root for all native Rust services & tools
├── Cargo.lock                       # Pinned supply-chain lockfile (audited via cargo-deny)
├── package.json                     # Internal WebUI build toolchain (pinned pnpm)
├── DEPS / viv.config.json           # Pinned Chromium commit SHA, Arti tag, toolchains
│
├── docs/                            # Architecture, ADRs, Threat Models, Policies
│   ├── ARCHITECTURE.md
│   ├── THREAT_MODEL.md
│   ├── PRIVACY_GUARANTEES.md        # Explicit guarantees + Tor non-parity disclosure
│   ├── LICENSING_COMPLIANCE.md
│   └── adr/                         # Numbered Architecture Decision Records
│
├── build/                           # GN configs, toolchain setup, signing & CI helpers
│   ├── args/
│   │   ├── win_x64_debug.gn
│   │   ├── win_x64_release.gn       # Official LTO/PGO + telemetry-stripped GN flags
│   │   └── win_arm64_release.gn
│   ├── signing/                     # Azure Trusted Signing / Ed25519 updater manifests
│   ├── updater/                     # Omaha 4 / delta patch generation configs
│   └── reproducible/                # Deterministic build checks & SBOM generator
│
├── patches/                         # LAST RESORT ONLY — minimal diffs against Chromium
│   ├── README.md                    # Policy: strict limit, owner + expiry justification
│   ├── net-stack/                   # Hooks unreachable via chromium_src
│   ├── blink-farbling/              # Minimal deterministic noise injection points
│   └── privacy-degoogle/            # Residual compile-time endpoint removals
│
├── chromium_src/                    # PREFERRED OVERRIDE LAYER (file-shadowing Chromium)
│   ├── chrome/browser/
│   │   ├── profiles/                # Profile & Container StoragePartition hooks
│   │   ├── ui/views/                # Window frame, Mica, Vertical Tabs injection
│   │   └── net/                     # Proxy & Conduit fail-closed routing hooks
│   ├── content/browser/             # Service registration for VIV utility processes
│   └── components/                  # Override defaults (metrics, autofill, sync)
│
├── src/viv/                         # PRIMARY VIV C++ CORE (Zero direct Chromium edits)
│   ├── app/                         # viv_main, branding, Windows manifest, icons
│   ├── browser/
│   │   ├── core/                    # VivBrowserProcess, lifecycle, flags
│   │   ├── containers/              # VIV Ghost: StoragePartition & ephemeral manager
│   │   ├── ledger/                  # VIV Ledger: lock-free ring buffer & posture grader
│   │   ├── shield/                  # Browser-side Shield orchestration & policy store
│   │   ├── conduit/                 # Tor mode window enforcement, stream isolation
│   │   ├── vault/                   # WebAuthn/Autofill broker (verified_origin enforcement)
│   │   ├── ai/                      # Lens orchestrator, user consent gates
│   │   └── policy/                  # Enterprise & local hardened preference defaults
│   ├── common/                      # Feature flags, viv:// URL constants, pref names
│   ├── mojom/                       # Audited IPC contracts
│   │   ├── shield.mojom
│   │   ├── ledger.mojom
│   │   ├── vault.mojom
│   │   ├── ai.mojom
│   │   ├── conduit.mojom
│   │   └── container.mojom
│   ├── renderer/                    # Content-world scriptlet injection & WebUI hooks
│   ├── sandbox/                     # Windows AppContainer/LPAC policy profiles
│   └── ui/
│       ├── views/                   # Native C++ toolbar, vertical rail, split-view, frame
│       ├── theme/                   # "Obsidian Precision" palette, Mica/Acrylic tokens
│       └── resources/               # Brand mark SVG/ICO, localized strings (.grd/.xtb)
│
├── services/                        # MEMORY-SAFE RUST SERVICES (Zero-Net by default)
│   ├── viv_shield/                  # Wrapper around adblock-rust + Ed25519 list verifier
│   ├── viv_vault/                   # Argon2id + XChaCha20-Poly1305 + Windows TPM/DPAPI
│   ├── viv_sanitizer/               # Untrusted HTML/DOM stripper & prompt-injection defense
│   ├── viv_ai/                      # ONNX Runtime DirectML / llama.cpp inference sandbox
│   ├── viv_conduit/                 # Arti embedded Tor client + SOCKS5 auth isolation
│   └── viv_common_rs/               # Shared zeroize types, IPC helpers, structured errors
│
├── webui/                           # INTERNAL PRIVILEGED UI (viv:// pages)
│   ├── shared/                      # Design tokens & reusable Obsidian Precision UI kit
│   ├── settings/                    # viv://settings
│   ├── shield_panel/                # Toolbar popover + viv://shield ledger viewer
│   ├── vault_ui/                    # viv://vault
│   ├── lens_sidebar/                # viv://ai local assistant sidebar
│   ├── newtab/                      # Zero-telemetry minimalist dashboard
│   └── conduit_landing/             # Tor mode status, circuit graph & threat disclaimer
│
├── scripts/                         # Developer & CI automation
│   ├── sync.py                      # Fetch pinned Chromium, apply chromium_src + patches
│   ├── build.py                     # Wrapper around gn/ninja/cargo + sccache
│   ├── rebase.py                    # Automated milestone bump + patch conflict report
│   ├── sign_and_pack.py             # Installer + Omaha delta + SBOM output
│   └── verify_zero_telemetry.py     # Packet-capture CI gate checking idle network calls
│
└── tests/                           # Multi-tier verification suite
    ├── unit/                        # C++ (gtest) + Rust (cargo test) unit tests
    ├── integration/                 # Mojo IPC boundary & container isolation tests
    ├── security/                    # Leak tests (DNS, WebRTC, IPv6, LAN, cache)
    │   ├── test_zero_telemetry.py
    │   ├── test_tor_fail_closed.py
    │   ├── test_ai_prompt_injection.py
    │   └── test_sandbox_tokens.ps1  # Inspects live Windows process SIDs/LPAC flags
    ├── fingerprinting/              # Automated entropy/farbling regression harness
    ├── e2e/                         # Playwright/CDP end-to-end UX & WebUI suites
    └── fuzz/                        # libFuzzer / cargo-fuzz targets (Mojo, sanitizer, lists)
```

---

## 8. Phased Development Roadmap

*(Timelines assume a focused 3–5 engineer team with dedicated CI build runners; multiply by 3–4× for solo execution.)*

```mermaid
flowchart LR
    P0["Phase 0: Foundation & CI (Weeks 1-4)"] --> P1["Phase 1: Hardened Core & Zero-Telemetry (Weeks 5-10)"]
    P1 --> P2["Phase 2: Native Shield, Ledger & Ghost (Weeks 11-18)"]
    P2 --> P3["Phase 3: Obsidian UI, Vault & Signing (Weeks 19-26)"]
    P3 --> P4["Phase 4: Conduit Tor & Local Lens AI (Weeks 27-36)"]
    P4 --> P5["Phase 5: Security Audit, Updater & GA (Weeks 37-44)"]
```

| Phase | Core Deliverables | Exit Gate / Go-No-Go Criteria |
| :--- | :--- | :--- |
| **Phase 0: Foundation & Build Automation** *(Wks 1–4)* | Repo scaffolding, `sync.py`/`build.py`, pinned Chromium Stable baseline, NVMe CI runners + `sccache`, initial branding (`viv.exe`, icons, `viv://` scheme), automated license check. | Clean reproducible Windows 10/11 build from scratch in CI; `viv.exe` launches cleanly with full Chromium sandbox active. |
| **Phase 1: Hardened Core & VIV Zero** *(Wks 5–10)* | Compile-time stripping of Google telemetry/RLZ/Sync/UMA/SafeBrowsing URL pings; automated `rebase.py` dry-run tested across 1 milestone jump; first `chromium_src` overrides. | **0 unauthorized outbound connections** during 10-minute idle capture + clean milestone rebase in `< 2` engineer-days. |
| **Phase 2: VIV Shield, Ledger & Ghost** *(Wks 11–18)* | `viv_shield` (`adblock-rust` + signed daily lists + cosmetic/scriptlet runner), deterministic session-seeded farbling, `viv_ledger` ring buffer, `viv_container` (StoragePartition + Burn-on-Close ephemeral tabs). | Passes Adblock/uBO syntax test suite; verified zero cross-container cookie/cache/localStorage leakage; farbling entropy tests green. |
| **Phase 3: Obsidian UI, Vault & Distribution Alpha** *(Wks 19–26)* | Windows 11 Mica frame, vertical tabs, split-view, WebUI (`viv://settings`, `viv://shield`, `viv://newtab`), `viv_vault` (Argon2id/XChaCha20-Poly1305/TPM/DPAPI + autofill), Azure Trusted Signing, Omaha 4 updater staging. | Smooth 60/120 Hz frame rendering; Vault passes cryptographic KATs + memory zeroize test; signed installer auto-updates from v0.1 → v0.2 with rollback verified. |
| **Phase 4: VIV Conduit (Tor) & VIV Lens (Local AI)** *(Wks 27–36)* | **Pre-Gate:** verify exact Arti APIs, pluggable transports, v3 onion support, Windows footprint, and stream isolation flags. Then build `viv_conduit` (embedded Arti + fail-closed proxy + WebRTC/DNS blocking + honest threat disclaimer UI); `viv_sanitizer` + `viv_ai` (ONNX DirectML / CPU quantized SLM inside Zero-Net AppContainer). Optional parallel track: standalone `VIV Relay` email-alias backend MVP. | **0 DNS / IPv6 / WebRTC / Clearnet fallback leaks** when Arti is killed mid-session; `viv_ai` verified unable to open TCP/UDP sockets at Windows OS level; passes prompt-injection corpus. |
| **Phase 5: External Audit, Hardening & GA** *(Wks 37–44)* | Independent third-party security audit (focus: Mojo IPC, `viv_vault`, `viv_conduit`, `viv_ai`), fuzzing campaign (30-day continuous), crash-reporting (strictly opt-in, scrubbed), public bug bounty program, Windows 10 22H2 compatibility matrix run. Widevine remains deferred until licensing/commercial gates are satisfied. | Zero open Critical/High audit findings; zero-day patch SLA drill completed in `≤ 72h`; SmartScreen clean install verified on Win11 (primary) and Win10 22H2 (compat) VMs. |

---

## 9. Risk Register

| ID | Risk Description | Likelihood | Impact | Severity | Concrete Mitigation Strategy |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **R-01** | **Upstream Rebase Drift / Patch Rot** breaks 4-week Chromium upgrades and delays CVE fixes. | High | Critical | **CRITICAL** | Enforce `src/viv` → `chromium_src` → minimal `patches/` policy; CI runs nightly sync against Chromium Beta/Dev to catch API breaks *weeks* before Stable lands. |
| **R-02** | **Zero-Day Patch Lag** leaves users vulnerable to actively exploited browser bugs. | Medium | Critical | **CRITICAL** | Automated build alerts on Chromium Stable security releases; pre-warmed `sccache` build pool; strict `≤ 72h` KEV SLA with staged auto-updater. |
| **R-03** | **False Anonymity Perception (Tor Mode)** causes high-risk users to rely on VIV instead of Tor Browser. | Medium | Critical | **HIGH** | Never market Tor Browser parity. Prominent non-dismissible threat-model disclosure on `viv://conduit` first launch; fail-closed routing; distinct violet window frame. |
| **R-04** | **Mojo IPC / Custom Service Sandbox Escape** introduced by new C++/Rust bridges. | Medium | Critical | **HIGH** | Mandatory security review for every `.mojom` change; strict Broker-side origin verification; fuzzing all IPC deserializers & `viv_sanitizer`; Zero-Net AppContainer on AI/Vault/Sanitizer. |
| **R-05** | **AI Prompt Injection / Data Exfiltration** via malicious web pages fed to `viv_ai`. | High | High | **HIGH** | Separate `viv_sanitizer` strips hidden CSS/script payloads; `viv_ai` has **zero network capability** and **zero tool/action execution** privileges; output strictly escaped text. |
| **R-06** | **SmartScreen Warnings / Signing Disruption** blocks user adoption or auto-updates. | High | Medium | **MEDIUM** | Use Azure Trusted Signing or HSM EV cert under stable legal entity; avoid frequent CA switches; ramp downloads via signed Beta ring before GA. |
| **R-07** | **Widevine DRM Rejection** breaks Netflix/Spotify/Disney+ for mainstream Windows users. | High | Medium | **MEDIUM** | Communicate roadmap transparently at launch; support DRM-free media + standard WebCodecs; pursue Google Widevine license once corporate entity & audit readiness are met. |
| **R-08** | **Build Infrastructure & Team Burnout** from multi-hour Chromium builds. | High | Medium | **MEDIUM** | Invest early in dedicated NVMe builders + `sccache`/remote build execution + component builds for daily local dev. |
| **R-09** | **Anti-Fingerprinting Breakage** (over-aggressive farbling breaks banking/captchas/Canvas apps). | Medium | Medium | **MEDIUM** | Per-site Shield toggle (Strict / Standard / Off) with transparent Ledger diff showing exactly which protection was toggled for that origin. |
| **R-10** | **Cryptographic Vault Bugs / Data Loss** lock users out of passwords. | Low | Critical | **HIGH** | Use only audited crates (`argon2`, `chacha20poly1305`), never custom crypto; versioned encrypted backup export; automated round-trip migration tests; external audit before GA. |

---

## 10. Testing Strategy & Security Acceptance Criteria

A release candidate **cannot promote to Stable** unless every mandatory gate below passes.

### 10.1 Automated Testing Pyramid

| Tier | Scope | Tools / Harness |
| :--- | :--- | :--- |
| **Unit Tests** | C++ core (`src/viv`), Rust services (`viv_shield`, `viv_vault`, `viv_sanitizer`, `viv_conduit`), crypto KATs | `gtest`, `cargo test`, NIST/RFC test vectors |
| **Fuzzing (Continuous)** | `adblock-rust` rule parser, `viv_sanitizer` HTML parser, Vault archive parser, custom `.mojom` receivers | `libFuzzer` / `cargo-fuzz` (ClusterFuzz-style corpus) |
| **Web Platform Tests (WPT)** | Regression checks on patched Blink/Network/DOM behaviors | Subset of upstream Chromium WPT |
| **Leak & Telemetry Gates** | Idle traffic check, DNS leak, IPv6 leak, WebRTC leak, captive portal probes, Tor kill-switch | Automated packet capture (Wireshark/`tshark` + local DNS sinkhole VM) |
| **Sandbox Audit Tests** | Inspect running Windows process tokens, integrity levels, AppContainer SIDs, `LPAC` flags, loaded DLL mitigations (CFG/CET) | PowerShell + Windows Process Explorer/Win32 token inspection suite |
| **Fingerprinting Tests** | Measure cross-site linkability of Canvas, WebGL, AudioContext, Navigator, and client hints | Headless test suite against local Cover Your Tracks-style testbed |
| **E2E & Update Drills** | Navigation, vertical tabs, split-view, container wipe, Vault lock/unlock, forced crash-loop updater rollback | Playwright/CDP + isolated Hyper-V Windows 10 22H2 & Windows 11 clean VMs |

### 10.2 Hard Release Security Acceptance Criteria

- [ ] **Zero-Telemetry Gate:** Clean profile left idle for 15 minutes sends **0** outbound packets (excluding user-initiated or explicitly opted-in signed filter-list checks).
- [ ] **Sandbox Verification Gate:**
  - All web Renderers run at Low/AppContainer integrity with **Strict Site Isolation** verified.
  - Network Service verified inside **Windows LPAC AppContainer**.
  - `viv_ai` and `viv_sanitizer` verified to return `WSAEACCES` / permission denied on outbound TCP/UDP connect attempts.
  - `viv_vault` confirmed unreachable from arbitrary renderer frames; verified zeroize of master key buffers on Lock.
- [ ] **VIV Shield Gate:**
  - Blocks ≥ 99% of baseline tracker/ad corpus without breaking top-100 productivity sites.
  - Session farbling produces **different hashes across different eTLD+1 origins** and **identical hashes within the same `(origin, session)`**.
- [ ] **VIV Ghost Gate:**
  - Closing an ephemeral container leaves **0 bytes** of cookies, localStorage, IndexedDB, or cache recoverable on disk for that container ID.
  - Cross-container tests prove zero shared HTTP cache, favicon cache, or service worker state.
- [ ] **VIV Conduit (Tor Mode) Gate:**
  - **0 DNS leaks** to system resolver (all resolution verified remote over Tor).
  - **0 WebRTC STUN/TURN local or public IP leaks**.
  - Killing `viv_conduit` mid-navigation results in immediate **connection error (fail-closed)** — never falls back to clearnet.
  - Rotating identity builds a fresh exit circuit and wipes transient partition state.
- [ ] **VIV Lens (Local AI) Gate:**
  - Works 100% offline with network adapter disabled.
  - Adversarial prompt-injection corpus (hidden white-on-white text, zero-width instructions, fake markdown links/scripts) executes **0 scripts, 0 navigations, and 0 unauthorized reads**.
- [ ] **Supply Chain & Updater Gate:**
  - Reproducible SBOM attached to release; `cargo audit` reports **0** Critical/High CVEs.
  - Unsigned or tampered update payload is cleanly rejected by Omaha verifier; simulated crash-loop triggers automatic rollback to previous healthy version.
- [ ] **Honest UX Gate:**
  - `viv://credits` accurately discloses Chromium/MPL-2.0/MIT/Apache/filter-list attributions.
  - `viv://conduit` clearly surfaces the Tor threat-model disclosure.

---

## 11. Recorded Architecture Decision Records (ADRs)

All five foundational decisions—plus Windows target/build topology and the optional Email Alias backend—have been formally approved and recorded in `docs/adr/`:

| ADR | Decision | Status | Summary |
| :--- | :--- | :--- | :--- |
| **[ADR-0001](file:///c:/Users/user/OneDrive/Documents/viv/docs/adr/ADR-0001-chromium-stable-foundation.md)** | Hardened Chromium Stable Foundation | `APPROVED` | `src/viv/` → `chromium_src/` → minimal `patches/`; Widevine DRM deferred until licensing/commercial gates met. |
| **[ADR-0002](file:///c:/Users/user/OneDrive/Documents/viv/docs/adr/ADR-0002-cpp-core-rust-services.md)** | C++ Native Core + Rust Security Services | `APPROVED` | Native Views/C++ broker core paired with isolated, memory-safe Rust utility services over audited Mojo IPC. |
| **[ADR-0003](file:///c:/Users/user/OneDrive/Documents/viv/docs/adr/ADR-0003-arti-tor-client.md)** | Arti Tor Client (Fail-Closed + API Gate) | `APPROVED (GATE REQUIRED)` | Planned Rust Tor client with strict fail-closed proxy & non-parity disclosure; exact APIs/PTs verified in Phase 4 gate. |
| **[ADR-0004](file:///c:/Users/user/OneDrive/Documents/viv/docs/adr/ADR-0004-offline-onnx-local-ai.md)** | Offline-First ONNX Runtime Local AI | `APPROVED` | Zero-Net AppContainer `viv_ai` using ONNX Runtime (DirectML/CPU); zero silent telemetry or tool execution. |
| **[ADR-0005](file:///c:/Users/user/OneDrive/Documents/viv/docs/adr/ADR-0005-modular-process-isolation.md)** | Modular Services & Strict Process Isolation | `APPROVED` | Per-service Windows restricted tokens, LPAC Network Service, Broker-verified origins, and testable invariants. |
| **[ADR-0006](file:///c:/Users/user/OneDrive/Documents/viv/docs/adr/ADR-0006-viv-relay-email-alias-backend.md)** | Separate VIV Relay Email Alias Backend | `APPROVED (DECOUPLED)` | Standalone server architecture (`docs/EMAIL_ALIAS_BACKEND.md`) for DNS auth, zero-retention forwarding, and anti-abuse. |
| **[ADR-0007](file:///c:/Users/user/OneDrive/Documents/viv/docs/adr/ADR-0007-windows-target-and-build-topology.md)** | Windows 11 Primary & Split Build Topology | `APPROVED` | Win11 x64 primary, Win10 22H2 separately tested compat target; 16GB/256GB laptop for dev vs. remote NVMe CI for Chromium builds. |

> [!NOTE]
> **Status:** Architecture Rev 1.1 is **approved**. **Phase 0** (Repository Scaffolding, Toolchain Verification, and Build Automation) is now underway. Open-source vs. source-available licensing for VIV's original modules remains tracked as a legal item prior to public distribution.
