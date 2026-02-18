# VPN and Censorship Resilience Design

## Status and Scope (As of February 18, 2026)
This document defines:
- Proposed design for high reliability when users submit via VPN/Tor/shared egress.
- Proposed design for reliability under internet censorship and partial blocking.
- Phase-by-phase implementation status in this repository.

This is a companion to:
- `implementation-blueprint.md`
- `secure-memorial-site-design.md`
- `ops/runbooks/admin-metrics.md`

## Goals
- Preserve strong anti-abuse and anti-bot controls.
- Avoid single points of failure in network paths commonly blocked or degraded.
- Keep submission available for legitimate users behind VPNs and censored networks.
- Keep moderation and telemetry quality high enough to adapt quickly.

## Constraints
- Client submits only encrypted records.
- Abuse pressure is expected.
- Cloudflare is currently the primary edge and API runtime.
- Some users will be on shared IPs (VPN exits, NAT gateways, Tor exits).

## Threat and Failure Model
- Turnstile endpoint unavailable or blocked on user path.
- CDN/script domains filtered intermittently.
- Shared egress IPs trigger strict per-IP rate limits.
- Selective TLS/SNI interference causing partial route failures.
- Active automation/fraud attempts blending into VPN traffic.

## Resilience Design for VPN Users

### Design Principles
- Prefer layered controls over single hard dependency.
- Treat IP as weak identity; combine multiple low-risk signals.
- Shift from binary block/allow to risk tiers.
- Keep anti-abuse controls server-side enforceable.

### Control Stack
1. Primary anti-bot: Turnstile.
2. Secure fallback anti-bot: signed challenge token + proof-of-work.
3. Composite rate limiting: fingerprint + IP envelope, not IP-only.
4. Risk tiers:
   - `allow`: normal limits.
   - `challenge`: tighter limits + challenge path accepted.
   - `deny`: temporary deny for high-risk signatures.
5. Replay protection and strict payload validation stay mandatory.

### Why This Helps VPN Users
- If Turnstile path fails, fallback preserves submit availability.
- Shared VPN exits no longer automatically starve all users behind one IP.
- Rate limits still constrain abusive patterns via fingerprint and risk tiering.

## Resilience Design for Internet Censorship

### Design Principles
- Minimize dependence on third-party domains likely to be filtered.
- Keep critical path self-hosted where possible.
- Design graceful degradation instead of hard failure where safe.
- Keep operational observability high for rapid route/workflow adaptation.

### Control Stack
1. Self-host static dependencies on first-party origin.
2. CSP restricted to first-party + minimally required external domains.
3. Challenge fallback for anti-bot when Turnstile is unreachable.
4. Censorship-aware observability:
   - Track fallback usage spikes.
   - Track anti-bot failures and risk denials by country/ASN.
5. Operational fallbacks (proposed next):
   - Optional alternate intake domain/fronting strategy.
   - Multiple distribution channels for safety/instructions.
   - Incident playbook for country-specific block events.

## Implementation Phases

## Phase 0: Baseline Hardening (Completed)
- Strict security headers, CSP, HSTS.
- Turnstile verification.
- Encrypted envelope submission.
- Replay protection and schema checks.

Primary files:
- `public/_headers`
- `public/assets/app.js`
- `worker/src/index.ts`

## Phase 1: VPN/Censorship Availability (Completed)
- Added anti-bot fallback challenge endpoint (`/api/v1/challenge`).
- Added client proof-of-work solve path when Turnstile is unavailable.
- Backend accepts Turnstile or validated fallback challenge.
- Replaced IP-only limiter with composite limiter (fingerprint + IP envelope).
- Removed `unpkg.com` dependency from Persian submit page.
- Tightened CSP to remove `unpkg.com` allowances.

Primary files:
- `worker/src/index.ts`
- `public/assets/app.js`
- `public/fa/submit.html`
- `public/_headers`
- `public/i18n/en.json`
- `public/i18n/fa.json`

## Phase 2: Risk-Tier Control and Abuse Telemetry (Completed)
- Added risk scoring and tiers (`allow`, `challenge`, `deny`).
- Enforced tier-based handling in submission path.
- Added anti-bot method metadata (`turnstile` vs `fallback`).
- Persisted richer abuse telemetry (risk tier/score/reasons, country, ASN, limiter dimensions).

Primary file:
- `worker/src/index.ts`

## Phase 3: Monitoring and Metrics Access (Completed)
- Added structured security event logging (`console.log` JSON).
- Added per-minute KV counters (`met:*`) with compact tags.
- Added authenticated admin metrics endpoint:
  - `GET /api/v1/admin/metrics`
  - token via `ADMIN_METRICS_TOKEN`
  - supports windowed aggregation and optional series.

Primary file:
- `worker/src/index.ts`

## Proposed Next Phases

## Phase 4: Censorship Operations Readiness (Proposed)
- Add runbook for country-specific block response:
  - trigger thresholds
  - communication templates
  - rollback/safe-mode procedures
- Add alerts on:
  - fallback share spikes
  - `anti_bot_failed` spikes
  - `risk_denied` spikes
  - sudden country/ASN anomaly.

## Phase 5: Multi-Path Delivery (Proposed)
- Optional alternate public domain and routing policy.
- Optional alternate API ingress path with same validation pipeline.
- Document tested failover sequence and expected user messaging.

## Phase 6: Trust and Abuse Model Tuning (Proposed)
- Tune thresholds using observed telemetry:
  - `RISK_CHALLENGE_THRESHOLD`
  - `RISK_DENY_THRESHOLD`
  - `RATE_LIMIT_*`
  - `POW_*`
- Add periodic review cadence (weekly during launch period, monthly after stabilization).

## Operational Configuration Checklist
- Set secrets:
  - `TURNSTILE_SECRET`
  - `CHALLENGE_HMAC_SECRET` (recommended dedicated secret)
  - `ADMIN_METRICS_TOKEN`
  - Setup/rotation steps: `ops/runbooks/admin-metrics.md`
- Tune vars:
  - `RATE_LIMIT_PER_MIN`
  - `RATE_LIMIT_BURST`
  - `RATE_LIMIT_IP_MULT`
  - `POW_DIFFICULTY_BITS`
  - `POW_TTL_SECONDS`
  - `RISK_CHALLENGE_THRESHOLD`
  - `RISK_DENY_THRESHOLD`

## Success Metrics
- Submission success rate from VPN-heavy regions remains stable.
- Fallback challenge usage is present but not dominant.
- False-positive block rate remains low while abuse volume is controlled.
- Time-to-detect and time-to-mitigate censorship events decreases over time.
