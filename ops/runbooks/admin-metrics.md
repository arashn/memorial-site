# Admin Metrics Runbook

## Purpose
Set and use the admin token for the Worker metrics endpoint:
- `GET /api/v1/admin/metrics`

## Prerequisites
- `wrangler` CLI installed
- Access to the Cloudflare account and Worker project
- Working directory: `worker/`

## Generate a Strong Random Secret
Use one of these:

```bash
# Base64 token (high entropy)
openssl rand -base64 48
```

```bash
# Hex token (64 hex chars = 32 random bytes)
openssl rand -hex 32
```

```bash
# URL-safe token
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

Guidance:
- Use at least 32 bytes of entropy.
- Do not reuse this secret across systems.
- Treat output as sensitive.

## Set or Rotate Admin Metrics Secret
1. Change into Worker directory:
   - `cd worker`
2. Set secret in Cloudflare Worker:
   - `wrangler secret put ADMIN_METRICS_TOKEN`
3. Enter a strong random token when prompted.
4. Deploy Worker:
   - `wrangler deploy`

Notes:
- This secret is not stored in source control.
- Rotating the token invalidates previous tokens immediately after deploy.

## Verify Endpoint Access
Use Bearer auth:

```bash
curl -sS "https://sepehrkojaee.com/api/v1/admin/metrics?minutes=60" \
  -H "Authorization: Bearer <ADMIN_METRICS_TOKEN>"
```

Or header token:

```bash
curl -sS "https://sepehrkojaee.com/api/v1/admin/metrics?minutes=60" \
  -H "x-admin-token: <ADMIN_METRICS_TOKEN>"
```

Optional time series:

```bash
curl -sS "https://sepehrkojaee.com/api/v1/admin/metrics?minutes=180&include_series=true" \
  -H "Authorization: Bearer <ADMIN_METRICS_TOKEN>"
```

## Expected Responses
- `200`: authorized and data returned
- `401`: missing/invalid token
- `405`: wrong method

## Security Guidance
- Never put token in frontend code or public docs.
- Prefer sending the token via `Authorization` header.
- Restrict who can read this runbook and deployment logs.
- Rotate token after suspected exposure or incident.
