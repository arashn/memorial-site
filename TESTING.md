# End-to-End Testing Runbook

Replace these placeholders before running commands:
- `YOUR_DOMAIN` (example: `sepehrkojaee.com`)
- `PATH_TO_OFFLINE_KEY_JSON` (output from `ops/scripts/generate-x25519-keypair.mjs`)
- `PATH_TO_EXPORTED_SUBMISSIONS` (local folder of exported R2 JSON objects)

## 1) Public Site Smoke Test
Open in browser:
- `https://YOUR_DOMAIN/`
- `https://YOUR_DOMAIN/en/submit.html`
- `https://YOUR_DOMAIN/fa/submit.html`
- `https://YOUR_DOMAIN/en/memorial.html`
- `https://YOUR_DOMAIN/fa/memorial.html`

Expected:
- Pages load without browser CSP errors.
- Language switch links work.
- `/` redirects to locale submit page (unless manual mode is used).

## 2) Worker Route and Health Check
Run:
```bash
curl -i https://YOUR_DOMAIN/api/v1/healthz
```

Expected:
- HTTP `200`
- JSON body includes `{"status":"ok"...}`
- Security headers present (`Strict-Transport-Security`, `Content-Security-Policy`, etc.)

Negative method check:
```bash
curl -i -X POST https://YOUR_DOMAIN/api/v1/healthz
```

Expected:
- HTTP `405`

## 3) Turnstile Enforcement Check
In browser, open `/en/submit.html` and click submit without completing Turnstile.

Expected:
- If Turnstile script is loaded: UI message asks to complete anti-bot check.
- If Turnstile script is blocked/unreachable: fallback anti-bot challenge path is used.

## 4) Happy-Path Submission
1. Open submit page.
2. Fill form with test data.
3. Complete Turnstile.
4. Submit.

Expected:
- UI shows success text.
- Network tab shows `POST /api/v1/submissions` returns `202`.

## 5) Encrypted-at-Rest Verification
Inspect the newest object in R2 bucket `memorial-site-submissions-encrypted-prod`.

Expected object shape:
- `submission_id`
- `received_at`
- `key_id`
- `enc_alg`
- `envelope.ciphertext_b64`
- `envelope.nonce_b64`
- `envelope.ephemeral_pubkey_b64`

Must not contain plaintext fields like `victim_name` or `description`.

## 6) Offline Decryption Verification
Run on offline machine:
```bash
node ops/scripts/decrypt-offline.mjs \
  --key PATH_TO_OFFLINE_KEY_JSON \
  --in PATH_TO_EXPORTED_SUBMISSIONS \
  --out /tmp/decrypted.ndjson
```

Expected:
- Script finishes with `decrypted=<n> failed=<m>` in stderr.
- `/tmp/decrypted.ndjson` has one JSON line per successfully decrypted record.
- Decrypted payload matches test submission fields.

## 7) Replay Protection Check
Use the same submission envelope twice (same `ciphertext_b64` + `nonce_b64`).

Expected:
- First request: `202`
- Second request: `409` (`replay_detected`)

## 8) Rate Limit Check
Send rapid repeated requests from same client/IP.

Expected:
- Some requests succeed initially.
- Subsequent requests return `429` with `retry-after`.

## 9) Memorial Publish Check
1. Add a verified test entry to `public/memorial/names.json`.
2. Deploy Pages.
3. Load memorial pages.

Expected:
- Entry appears in both English and Persian memorial pages.
- No submitter-identifying data is present.

## 10) Headers and TLS Check
Run:
```bash
curl -I https://YOUR_DOMAIN/en/submit.html
curl -I https://YOUR_DOMAIN/api/v1/healthz
```

Expected:
- HTTPS works.
- Security headers are present.
- `Cache-Control` behavior matches config (`no-store` generally, short cache for memorial JSON).

## 11) Failure Triage Hints
- `/api/v1/healthz` works on `workers.dev` but not on domain:
  - Worker route/zone mapping issue.
- Submit fails with `401`:
  - Turnstile secret/site key mismatch or hostname mismatch.
- Submit fails with `400 invalid_key_id` or keyset errors:
  - Drift between `public/keys/public-keyset.json` and Worker `PUBLIC_KEYSET_JSON`.
- No data in R2:
  - Wrong `SUBMISSIONS_BUCKET` binding or deploy target mismatch.

## 12) VPN Failure-Injection Matrix (Original vs Current)
Goal:
- Reproduce scenarios where the original design failed under VPN/censorship conditions.
- Verify current implementation behavior is improved.

Preconditions:
- `CURRENT` = current deployed code.
- `ORIGINAL` = baseline before VPN/censorship resilience phases (Turnstile hard dependency, IP-only limiter, external CDN dependency).
- Use one normal network and at least 2 VPN exits.

### 12.1 Turnstile Unreachable (Original hard-fail)
Steps:
1. Open `/en/submit.html` in browser.
2. In DevTools, block URL pattern:
   - `https://challenges.cloudflare.com/*`
3. Fill and submit form.

Expected:
- `ORIGINAL`: submission fails (anti-bot cannot complete).
- `CURRENT`: submission can proceed via fallback challenge path and may succeed with `202`.

Record:
- UI status text, `POST /api/v1/submissions` status, and error payload.

### 12.2 Shared VPN Exit Saturation (Original IP-only limiter pain)
Steps:
1. Connect multiple clients/browsers through the same VPN exit.
2. Submit rapidly from each client within the same minute.

Expected:
- `ORIGINAL`: broad `429` spikes affecting legitimate users behind same exit IP.
- `CURRENT`: fewer collateral `429` due to composite limiter (IP + fingerprint + risk tier).

Record:
- Count of `202` vs `429`.
- `retry-after` headers.

### 12.3 Third-Party CDN Block (Original FA dependency failure)
Steps:
1. Open `/fa/submit.html`.
2. Block URL pattern:
   - `https://unpkg.com/*`
3. Reload page and test form/date UX.

Expected:
- `ORIGINAL`: FA page features degrade/break due to external dependency.
- `CURRENT`: no impact from `unpkg` blocking (assets are self-hosted).

Record:
- Console/network errors and date input behavior.

### 12.4 VPN Exit Rotation
Steps:
1. Submit test forms while switching VPN country/server every attempt.
2. Repeat for at least 10 attempts.

Expected:
- `ORIGINAL`: unstable submit success due to anti-bot/path fragility.
- `CURRENT`: improved completion from fallback + tiered handling.

Record:
- Per-attempt status code and completion ratio.

### 12.5 Tor/Noisy Egress Path
Steps:
1. Submit from Tor or noisy shared egress.
2. Repeat small burst of attempts.

Expected:
- `ORIGINAL`: likely frequent hard failures or broad rate-limit effects.
- `CURRENT`: higher challenge/risk responses, but legitimate submits should still be possible at controlled rate.

Record:
- `202`, `401 anti_bot_failed`, `429 rate_limited`, `403 risk_denied`.

### 12.6 Metrics Validation (Optional but Recommended)
After running scenarios, query admin metrics endpoint:

```bash
curl -sS "https://YOUR_DOMAIN/api/v1/admin/metrics?minutes=120&include_series=true" \
  -H "Authorization: Bearer <ADMIN_METRICS_TOKEN>"
```

Check for expected spikes in:
- `breakdown.reasons.anti_bot_failed`
- `breakdown.reasons.rate_limited`
- `breakdown.events.submission_blocked`
- `breakdown.methods.fallback`

Pass criteria:
- Scenarios that previously hard-failed are reproducible in `ORIGINAL`.
- In `CURRENT`, submit success is improved under blocked Turnstile and shared VPN egress while abuse controls remain active.
