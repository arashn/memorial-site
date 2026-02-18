export interface Env {
  TURNSTILE_SECRET: string;
  CHALLENGE_HMAC_SECRET?: string;
  ADMIN_METRICS_TOKEN?: string;
  PUBLIC_KEYSET_JSON: string;
  MAX_BODY_BYTES: string;
  RATE_LIMIT_PER_MIN: string;
  RATE_LIMIT_BURST: string;
  RATE_LIMIT_IP_MULT?: string;
  REPLAY_TTL_SECONDS: string;
  POW_DIFFICULTY_BITS?: string;
  POW_TTL_SECONDS?: string;
  RISK_CHALLENGE_THRESHOLD?: string;
  RISK_DENY_THRESHOLD?: string;
  ENVIRONMENT: string;
  SUBMISSIONS_BUCKET: R2Bucket;
  RATE_LIMIT_KV: KVNamespace;
  REPLAY_KV: KVNamespace;
}

type SubmissionEnvelope = {
  version: string;
  ciphertext_b64: string;
  nonce_b64: string;
  ephemeral_pubkey_b64: string;
  enc_alg: string;
  key_id: string;
  turnstile_token: string;
  challenge_token?: string;
  pow_nonce?: string;
  client_ts: string;
  honeypot: string;
};

const FORM_VERSION = "2026-01-01";
const ACCEPTED_ALGS = new Set(["x25519-aes-256-gcm-v1"]);
const STATS_COUNT_KEY = "stats:submission_count";
const STATS_SYNCED_AT_KEY = "stats:submission_count_synced_at";
const STATS_REFRESH_INTERVAL_SECONDS = 300;
const CHALLENGE_VERSION = "v1";

type RiskTier = "allow" | "challenge" | "deny";

type RiskAssessment = {
  tier: RiskTier;
  score: number;
  reasons: string[];
  country: string;
  asn: string;
  ip: string;
  uaHash: string;
};

type AntiBotResult = {
  ok: boolean;
  method: "turnstile" | "fallback" | "none";
  challengeBits: number | null;
};

type RateLimitResult = {
  allowed: boolean;
  remaining: number;
  fpRemaining: number;
  ipRemaining: number;
  effectiveLimit: number;
  effectiveBurst: number;
  ipLimit: number;
};

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    try {
      if (url.pathname === "/api/v1/healthz") {
        if (request.method !== "GET") return json({ error: "method_not_allowed" }, 405);
        return json({ status: "ok", environment: env.ENVIRONMENT || "unknown" }, 200);
      }

      if (url.pathname === "/api/v1/stats") {
        if (request.method !== "GET") return json({ error: "method_not_allowed" }, 405);
        return await handleStats(env);
      }

      if (url.pathname === "/api/v1/challenge") {
        if (request.method !== "GET") return json({ error: "method_not_allowed" }, 405);
        return await handleChallenge(env);
      }

      if (url.pathname === "/api/v1/admin/metrics") {
        if (request.method !== "GET") return json({ error: "method_not_allowed" }, 405);
        return await handleAdminMetrics(request, env);
      }

      if (url.pathname === "/api/v1/submissions") {
        if (request.method !== "POST") return json({ error: "method_not_allowed" }, 405);
        return await handleSubmission(request, env);
      }

      return json({ error: "not_found" }, 404);
    } catch {
      return json({ error: "internal_error" }, 500);
    }
  }
};

async function handleSubmission(request: Request, env: Env): Promise<Response> {
  const contentType = request.headers.get("content-type") || "";
  if (!contentType.toLowerCase().includes("application/json")) {
    return json({ error: "unsupported_media_type" }, 415);
  }

  const maxBodyBytes = toPositiveInt(env.MAX_BODY_BYTES, 71680);
  const raw = await request.text();
  if (new TextEncoder().encode(raw).byteLength > maxBodyBytes) {
    return json({ error: "payload_too_large" }, 413);
  }

  let body: SubmissionEnvelope;
  try {
    body = JSON.parse(raw) as SubmissionEnvelope;
  } catch {
    await recordSecurityEvent(env, "submission_rejected", { reason: "invalid_json" });
    return json({ error: "invalid_json" }, 400);
  }

  const validationError = validateEnvelope(body, env.PUBLIC_KEYSET_JSON);
  if (validationError) {
    await recordSecurityEvent(env, "submission_rejected", { reason: validationError });
    return json({ error: validationError }, 400);
  }

  if (body.honeypot !== "") {
    await recordSecurityEvent(env, "submission_rejected", { reason: "honeypot_triggered" });
    return json({ error: "invalid_request" }, 400);
  }

  const risk = await assessRequestRisk(request, body, env);
  if (risk.tier === "deny") {
    await recordSecurityEvent(env, "submission_blocked", {
      reason: "risk_denied",
      tier: risk.tier,
      country: risk.country,
      asn: risk.asn
    });
    return json({ error: "risk_denied" }, 403, { "retry-after": "600" });
  }

  const antiBotResult = await verifyAntiBot(body, request, env);
  if (!antiBotResult.ok) {
    await recordSecurityEvent(env, "submission_rejected", {
      reason: "anti_bot_failed",
      tier: risk.tier,
      method: antiBotResult.method
    });
    return json({ error: "anti_bot_failed" }, 401);
  }

  const rateResult = await checkRateLimit(env, risk, antiBotResult);
  if (!rateResult.allowed) {
    await recordSecurityEvent(env, "submission_rejected", {
      reason: "rate_limited",
      tier: risk.tier,
      method: antiBotResult.method
    });
    return json({ error: "rate_limited" }, 429, { "retry-after": "60" });
  }

  const replayKey = await sha256Hex(`${body.ciphertext_b64}.${body.nonce_b64}`);
  const replaySeen = await env.REPLAY_KV.get(replayKey);
  if (replaySeen) {
    await recordSecurityEvent(env, "submission_rejected", {
      reason: "replay_detected",
      tier: risk.tier,
      method: antiBotResult.method
    });
    return json({ error: "replay_detected" }, 409);
  }

  const submissionId = `sub_${crypto.randomUUID().replace(/-/g, "")}`;
  const receivedAt = new Date().toISOString();
  const objectKey = objectKeyFromDate(receivedAt, submissionId);

  const storedObject = {
    submission_id: submissionId,
    received_at: receivedAt,
    key_id: body.key_id,
    enc_alg: body.enc_alg,
    envelope: {
      version: body.version,
      ciphertext_b64: body.ciphertext_b64,
      nonce_b64: body.nonce_b64,
      ephemeral_pubkey_b64: body.ephemeral_pubkey_b64,
      client_ts: body.client_ts
    },
    abuse: {
      anti_bot_method: antiBotResult.method,
      anti_bot_challenge_bits: antiBotResult.challengeBits,
      risk_tier: risk.tier,
      risk_score: risk.score,
      risk_reasons: risk.reasons,
      cf_country: risk.country,
      cf_asn: risk.asn,
      ua_hash: risk.uaHash,
      rate_limited_remaining: rateResult.remaining,
      rate_limit_fp_remaining: rateResult.fpRemaining,
      rate_limit_ip_remaining: rateResult.ipRemaining,
      rate_limit_effective_limit: rateResult.effectiveLimit,
      rate_limit_effective_burst: rateResult.effectiveBurst,
      rate_limit_ip_limit: rateResult.ipLimit
    }
  };

  await env.SUBMISSIONS_BUCKET.put(objectKey, JSON.stringify(storedObject), {
    httpMetadata: { contentType: "application/json" }
  });

  const replayTtlSeconds = toPositiveInt(env.REPLAY_TTL_SECONDS, 86400);
  await env.REPLAY_KV.put(replayKey, "1", { expirationTtl: replayTtlSeconds });

  // Best-effort cache update to keep stats endpoint fresh between scheduled refreshes.
  await updateCachedSubmissionCount(env);

  await recordSecurityEvent(env, "submission_accepted", {
    tier: risk.tier,
    method: antiBotResult.method,
    country: risk.country,
    asn: risk.asn
  });

  return json(
    {
      status: "accepted",
      submission_id: submissionId,
      received_at: receivedAt
    },
    202
  );
}

async function handleStats(env: Env): Promise<Response> {
  const count = await getSubmissionCount(env);
  return json(
    {
      submissions_count: count,
      as_of: new Date().toISOString()
    },
    200
  );
}

async function handleChallenge(env: Env): Promise<Response> {
  const secret = getChallengeSecret(env);
  if (!secret) {
    await recordSecurityEvent(env, "challenge_unavailable", { reason: "missing_secret" });
    return json({ error: "challenge_unavailable" }, 503);
  }

  const ttlSeconds = toPositiveInt(env.POW_TTL_SECONDS, 300);
  const difficultyBits = clamp(toPositiveInt(env.POW_DIFFICULTY_BITS, 16), 12, 22);
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const nonce = crypto.randomUUID().replace(/-/g, "") + crypto.randomUUID().replace(/-/g, "").slice(0, 8);
  const payload = `${CHALLENGE_VERSION}.${nonce}.${exp}.${difficultyBits}`;
  const signature = await signChallengePayload(payload, secret);
  const token = `${bytesToBase64Url(new TextEncoder().encode(payload))}.${bytesToBase64Url(signature)}`;

  await recordSecurityEvent(env, "challenge_issued", { bits: difficultyBits });

  return json(
    {
      challenge_token: token,
      difficulty_bits: difficultyBits,
      expires_at: new Date(exp * 1000).toISOString()
    },
    200
  );
}

async function handleAdminMetrics(request: Request, env: Env): Promise<Response> {
  if (!isAuthorizedAdminRequest(request, env)) {
    return json({ error: "unauthorized" }, 401);
  }

  const url = new URL(request.url);
  const requestedMinutes = Number(url.searchParams.get("minutes") || "60");
  const windowMinutes = clamp(Number.isFinite(requestedMinutes) ? Math.floor(requestedMinutes) : 60, 1, 1440);
  const includeSeries = (url.searchParams.get("include_series") || "").toLowerCase() === "true";

  const now = new Date();
  const endMinute = formatUtcMinute(now);
  const startDate = new Date(now.getTime() - (windowMinutes - 1) * 60_000);
  const startMinute = formatUtcMinute(startDate);

  const dayPrefixes = buildUtcDayPrefixes(startDate, now);
  const keys: string[] = [];
  for (const dayPrefix of dayPrefixes) {
    const prefix = `met:${dayPrefix}`;
    let cursor: string | undefined;
    do {
      const page = await env.RATE_LIMIT_KV.list({ prefix, cursor, limit: 1000 });
      for (const item of page.keys) {
        keys.push(item.name);
      }
      cursor = page.list_complete ? undefined : page.cursor;
    } while (cursor);
  }

  const events: Record<string, number> = {};
  const reasons: Record<string, number> = {};
  const tiers: Record<string, number> = {};
  const methods: Record<string, number> = {};
  const byMinuteEvent: Record<string, number> = {};
  let matchedKeys = 0;
  let total = 0;

  for (const key of keys) {
    const parsed = parseMetricKey(key);
    if (!parsed) continue;
    if (parsed.minute < startMinute || parsed.minute > endMinute) continue;

    const count = Number((await env.RATE_LIMIT_KV.get(key)) || "0");
    if (!Number.isFinite(count) || count <= 0) continue;

    matchedKeys += 1;
    total += count;
    events[parsed.event] = (events[parsed.event] || 0) + count;

    const reason = parsed.tags.reason;
    if (reason) reasons[reason] = (reasons[reason] || 0) + count;
    const tier = parsed.tags.tier;
    if (tier) tiers[tier] = (tiers[tier] || 0) + count;
    const method = parsed.tags.method;
    if (method) methods[method] = (methods[method] || 0) + count;

    if (includeSeries) {
      const seriesKey = `${parsed.minute}|${parsed.event}`;
      byMinuteEvent[seriesKey] = (byMinuteEvent[seriesKey] || 0) + count;
    }
  }

  const series = includeSeries
    ? Object.entries(byMinuteEvent)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([key, count]) => {
          const [minute, event] = key.split("|");
          return { minute, event, count };
        })
    : undefined;

  return json(
    {
      window_minutes: windowMinutes,
      window_start_utc: minuteToIso(startMinute),
      window_end_utc: minuteToIso(endMinute),
      scanned_keys: keys.length,
      matched_keys: matchedKeys,
      total_events: total,
      breakdown: {
        events,
        reasons,
        tiers,
        methods
      },
      ...(includeSeries ? { series } : {})
    },
    200
  );
}

function validateEnvelope(body: SubmissionEnvelope, keysetJson: string): string | null {
  if (!body || typeof body !== "object") return "invalid_body";
  if (body.version !== FORM_VERSION) return "invalid_version";
  if (!isBase64(body.ciphertext_b64) || body.ciphertext_b64.length > 65536) return "invalid_ciphertext";
  if (!isBase64(body.nonce_b64) || base64DecodedLength(body.nonce_b64) !== 12) return "invalid_nonce";
  if (!isBase64(body.ephemeral_pubkey_b64) || base64DecodedLength(body.ephemeral_pubkey_b64) !== 32) {
    return "invalid_ephemeral_pubkey";
  }
  if (!ACCEPTED_ALGS.has(body.enc_alg)) return "invalid_enc_alg";
  if (typeof body.turnstile_token !== "string") return "invalid_turnstile_token";
  if (body.challenge_token !== undefined && typeof body.challenge_token !== "string") return "invalid_challenge_token";
  if (body.pow_nonce !== undefined && typeof body.pow_nonce !== "string") return "invalid_pow_nonce";
  const hasTurnstile = body.turnstile_token.trim().length > 0;
  const hasFallback = Boolean(body.challenge_token && body.challenge_token.trim() && body.pow_nonce && body.pow_nonce.trim());
  if (!hasTurnstile && !hasFallback) return "missing_anti_bot_proof";
  if (typeof body.honeypot !== "string") return "invalid_honeypot";

  if (!isFreshTimestamp(body.client_ts, 10 * 60 * 1000)) return "invalid_client_ts";

  let keyset: { active: string; keys: Record<string, string> };
  try {
    keyset = JSON.parse(keysetJson) as { active: string; keys: Record<string, string> };
  } catch {
    return "invalid_keyset";
  }

  if (!keyset.keys || typeof keyset.keys !== "object") return "invalid_keyset";
  if (!body.key_id || !(body.key_id in keyset.keys)) return "invalid_key_id";
  if (typeof keyset.keys[body.key_id] !== "string" || base64DecodedLength(keyset.keys[body.key_id]) !== 32) {
    return "invalid_keyset";
  }
  return null;
}

async function verifyTurnstile(token: string, request: Request, secret: string): Promise<boolean> {
  const ip = request.headers.get("CF-Connecting-IP") || "";
  const form = new URLSearchParams();
  form.set("secret", secret);
  form.set("response", token);
  if (ip) form.set("remoteip", ip);

  const res = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form
  });

  if (!res.ok) return false;
  const data = (await res.json()) as { success?: boolean };
  return data.success === true;
}

async function verifyAntiBot(body: SubmissionEnvelope, request: Request, env: Env): Promise<AntiBotResult> {
  if (body.turnstile_token.trim()) {
    try {
      if (await verifyTurnstile(body.turnstile_token, request, env.TURNSTILE_SECRET)) {
        return { ok: true, method: "turnstile", challengeBits: null };
      }
    } catch {
      // Fall through to challenge proof when Turnstile cannot be reached.
    }
  }
  const fallback = await verifyFallbackChallenge(body, env);
  if (fallback.ok) return fallback;
  return { ok: false, method: "none", challengeBits: null };
}

async function verifyFallbackChallenge(body: SubmissionEnvelope, env: Env): Promise<AntiBotResult> {
  if (!body.challenge_token || !body.pow_nonce) return { ok: false, method: "none", challengeBits: null };
  if (!/^[A-Za-z0-9_-]{1,96}$/.test(body.pow_nonce)) return { ok: false, method: "none", challengeBits: null };

  const secret = getChallengeSecret(env);
  if (!secret) return { ok: false, method: "none", challengeBits: null };

  const parsed = await verifyChallengeToken(body.challenge_token, secret);
  if (!parsed) return { ok: false, method: "none", challengeBits: null };
  if (parsed.exp <= Math.floor(Date.now() / 1000)) return { ok: false, method: "none", challengeBits: null };
  if (parsed.version !== CHALLENGE_VERSION) return { ok: false, method: "none", challengeBits: null };
  if (!Number.isInteger(parsed.bits) || parsed.bits < 12 || parsed.bits > 22) return { ok: false, method: "none", challengeBits: null };

  const usedChallengeKey = `pow:used:${parsed.nonce}`;
  const used = await env.REPLAY_KV.get(usedChallengeKey);
  if (used) return { ok: false, method: "none", challengeBits: null };

  const digest = await sha256Bytes(`${body.challenge_token}:${body.pow_nonce}`);
  if (leadingZeroBits(digest) < parsed.bits) return { ok: false, method: "none", challengeBits: null };

  const ttl = Math.max(60, parsed.exp - Math.floor(Date.now() / 1000) + 60);
  await env.REPLAY_KV.put(usedChallengeKey, "1", { expirationTtl: ttl });
  return { ok: true, method: "fallback", challengeBits: parsed.bits };
}

async function checkRateLimit(
  env: Env,
  risk: RiskAssessment,
  antiBot: AntiBotResult
): Promise<RateLimitResult> {
  const ip = risk.ip;
  const limit = toPositiveInt(env.RATE_LIMIT_PER_MIN, 5);
  const burst = toPositiveInt(env.RATE_LIMIT_BURST, 10);
  const ipMult = toPositiveInt(env.RATE_LIMIT_IP_MULT, 6);
  const riskFactor = risk.tier === "challenge" ? 0.6 : 1;
  const antiBotFactor = antiBot.method === "fallback" ? 0.8 : 1;
  const effectiveLimit = Math.max(1, Math.floor(limit * riskFactor * antiBotFactor));
  const effectiveBurst = Math.max(effectiveLimit, Math.floor(burst * riskFactor * antiBotFactor));
  const nowMinute = Math.floor(Date.now() / 60000);
  const fingerprint = risk.uaHash;
  const ipKey = `rl:ip:${ip}:${nowMinute}`;
  const fpKey = `rl:fp:${fingerprint}:${nowMinute}`;

  const [ipCurrentRaw, fpCurrentRaw] = await Promise.all([env.RATE_LIMIT_KV.get(ipKey), env.RATE_LIMIT_KV.get(fpKey)]);
  const ipCurrent = Number(ipCurrentRaw || "0");
  const fpCurrent = Number(fpCurrentRaw || "0");
  const ipNext = ipCurrent + 1;
  const fpNext = fpCurrent + 1;
  const ipLimit = effectiveLimit * ipMult;
  const ipBurst = Math.max(ipLimit, effectiveBurst * ipMult);

  if (fpNext > effectiveBurst || fpNext > effectiveLimit) {
    return {
      allowed: false,
      remaining: 0,
      fpRemaining: 0,
      ipRemaining: 0,
      effectiveLimit,
      effectiveBurst,
      ipLimit
    };
  }
  if (ipNext > ipBurst) {
    return {
      allowed: false,
      remaining: 0,
      fpRemaining: 0,
      ipRemaining: 0,
      effectiveLimit,
      effectiveBurst,
      ipLimit
    };
  }

  await Promise.all([
    env.RATE_LIMIT_KV.put(ipKey, String(ipNext), { expirationTtl: 120 }),
    env.RATE_LIMIT_KV.put(fpKey, String(fpNext), { expirationTtl: 120 })
  ]);
  const fpRemaining = Math.max(0, effectiveLimit - fpNext);
  const ipRemaining = Math.max(0, Math.floor((ipLimit - ipNext) / Math.max(1, ipMult)));
  return {
    allowed: true,
    remaining: Math.min(fpRemaining, ipRemaining),
    fpRemaining,
    ipRemaining,
    effectiveLimit,
    effectiveBurst,
    ipLimit
  };
}

async function assessRequestRisk(request: Request, body: SubmissionEnvelope, env: Env): Promise<RiskAssessment> {
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const country = request.headers.get("CF-IPCountry") || "unknown";
  const asn = request.headers.get("CF-Connecting-ASN") || "unknown";
  const ua = request.headers.get("User-Agent") || "";
  const lang = request.headers.get("Accept-Language") || "";
  const platform = request.headers.get("Sec-CH-UA-Platform") || "";
  const fetchMode = request.headers.get("Sec-Fetch-Mode") || "";
  const fetchSite = request.headers.get("Sec-Fetch-Site") || "";
  const uaHash = await sha256Hex(`${ua}|${lang}|${platform}`);

  let score = 0;
  const reasons: string[] = [];

  if (ip === "unknown") {
    score += 2;
    reasons.push("missing_ip");
  }
  if (!ua) {
    score += 2;
    reasons.push("missing_ua");
  }
  if (ua && /(bot|spider|crawler|curl|wget|python|aiohttp|scrapy|headless)/i.test(ua)) {
    score += 4;
    reasons.push("automation_ua");
  }
  if (!lang) {
    score += 1;
    reasons.push("missing_accept_language");
  }
  if (!fetchMode || !fetchSite) {
    score += 1;
    reasons.push("missing_fetch_metadata");
  }
  if (!body.turnstile_token.trim()) {
    score += 1;
    reasons.push("no_turnstile_token");
  }
  if (body.challenge_token && body.pow_nonce) {
    score += 1;
    reasons.push("fallback_challenge_path");
  }
  if (country === "T1") {
    score += 2;
    reasons.push("tor_exit_country_code");
  }
  if (asn === "unknown") {
    score += 1;
    reasons.push("missing_asn");
  }

  const challengeThreshold = toPositiveInt(env.RISK_CHALLENGE_THRESHOLD, 3);
  const denyThreshold = Math.max(challengeThreshold + 1, toPositiveInt(env.RISK_DENY_THRESHOLD, 7));
  const tier: RiskTier = score >= denyThreshold ? "deny" : score >= challengeThreshold ? "challenge" : "allow";

  return { tier, score, reasons, country, asn, ip, uaHash };
}

async function getSubmissionCount(env: Env): Promise<number> {
  const now = Math.floor(Date.now() / 1000);
  const syncedAtRaw = await env.RATE_LIMIT_KV.get(STATS_SYNCED_AT_KEY);
  const syncedAt = Number(syncedAtRaw || "0");
  const cachedRaw = await env.RATE_LIMIT_KV.get(STATS_COUNT_KEY);
  const cached = Number(cachedRaw || "0");

  if (Number.isFinite(cached) && now - syncedAt <= STATS_REFRESH_INTERVAL_SECONDS) {
    return Math.max(0, Math.floor(cached));
  }

  const freshCount = await countSubmissionsInR2(env.SUBMISSIONS_BUCKET);
  await env.RATE_LIMIT_KV.put(STATS_COUNT_KEY, String(freshCount), { expirationTtl: 7 * 24 * 3600 });
  await env.RATE_LIMIT_KV.put(STATS_SYNCED_AT_KEY, String(now), { expirationTtl: 7 * 24 * 3600 });
  return freshCount;
}

async function updateCachedSubmissionCount(env: Env): Promise<void> {
  const now = Math.floor(Date.now() / 1000);
  const cachedRaw = await env.RATE_LIMIT_KV.get(STATS_COUNT_KEY);
  const cached = Number(cachedRaw || "0");
  const next = Number.isFinite(cached) ? Math.max(0, Math.floor(cached) + 1) : 1;
  await env.RATE_LIMIT_KV.put(STATS_COUNT_KEY, String(next), { expirationTtl: 7 * 24 * 3600 });
  await env.RATE_LIMIT_KV.put(STATS_SYNCED_AT_KEY, String(now), { expirationTtl: 7 * 24 * 3600 });
}

async function countSubmissionsInR2(bucket: R2Bucket): Promise<number> {
  let total = 0;
  let cursor: string | undefined;

  while (true) {
    const page = await bucket.list({ cursor });
    total += page.objects.length;
    if (!page.truncated || !page.cursor) break;
    cursor = page.cursor;
  }

  return total;
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await sha256Bytes(input);
  const arr = Array.from(new Uint8Array(digest));
  return arr.map((x) => x.toString(16).padStart(2, "0")).join("");
}

async function sha256Bytes(input: string): Promise<Uint8Array> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

function objectKeyFromDate(isoTime: string, submissionId: string): string {
  const [date] = isoTime.split("T");
  const [yyyy, mm, dd] = date.split("-");
  return `${yyyy}/${mm}/${dd}/${submissionId}.json`;
}

function isBase64(value: unknown): boolean {
  if (typeof value !== "string" || value.length === 0) return false;
  return /^[A-Za-z0-9+/=]+$/.test(value);
}

function base64DecodedLength(value: string): number {
  try {
    return atob(value).length;
  } catch {
    return -1;
  }
}

function isFreshTimestamp(value: unknown, skewMs: number): boolean {
  if (typeof value !== "string") return false;
  const ts = Date.parse(value);
  if (Number.isNaN(ts)) return false;
  return Math.abs(Date.now() - ts) <= skewMs;
}

function toPositiveInt(value: string | undefined, fallback: number): number {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

function getChallengeSecret(env: Env): string {
  return env.CHALLENGE_HMAC_SECRET || env.TURNSTILE_SECRET || "";
}

async function signChallengePayload(payload: string, secret: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(payload));
  return new Uint8Array(signature);
}

async function verifyChallengeToken(
  token: string,
  secret: string
): Promise<{ version: string; nonce: string; exp: number; bits: number } | null> {
  const parts = token.split(".");
  if (parts.length !== 2) return null;

  const payloadBytes = base64UrlToBytes(parts[0]);
  const sigBytes = base64UrlToBytes(parts[1]);
  if (!payloadBytes || !sigBytes) return null;

  const payload = new TextDecoder().decode(payloadBytes);
  const expectedSig = await signChallengePayload(payload, secret);
  if (!constantTimeEqual(sigBytes, expectedSig)) return null;

  const [version, nonce, expRaw, bitsRaw] = payload.split(".");
  const exp = Number(expRaw);
  const bits = Number(bitsRaw);
  if (!version || !nonce || !Number.isFinite(exp) || !Number.isFinite(bits)) return null;
  return { version, nonce, exp: Math.floor(exp), bits: Math.floor(bits) };
}

function leadingZeroBits(bytes: Uint8Array): number {
  let bits = 0;
  for (const byte of bytes) {
    if (byte === 0) {
      bits += 8;
      continue;
    }
    for (let i = 7; i >= 0; i -= 1) {
      if ((byte & (1 << i)) === 0) bits += 1;
      else return bits;
    }
  }
  return bits;
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) {
    bin += String.fromCharCode(b);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(value: string): Uint8Array | null {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  try {
    const raw = atob(padded);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i += 1) {
      out[i] = raw.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function json(payload: unknown, status: number, extraHeaders: Record<string, string> = {}): Response {
  const headers = new Headers(extraHeaders);
  headers.set("content-type", "application/json; charset=utf-8");
  applySecurityHeaders(headers, true);
  return new Response(JSON.stringify(payload), { status, headers });
}

function isAuthorizedAdminRequest(request: Request, env: Env): boolean {
  const token = (env.ADMIN_METRICS_TOKEN || "").trim();
  if (!token) return false;

  const auth = request.headers.get("authorization") || "";
  if (auth.startsWith("Bearer ")) {
    const provided = auth.slice("Bearer ".length).trim();
    if (provided && provided === token) return true;
  }

  const headerToken = (request.headers.get("x-admin-token") || "").trim();
  if (headerToken && headerToken === token) return true;
  return false;
}

function formatUtcMinute(date: Date): string {
  return (
    `${date.getUTCFullYear()}` +
    `${String(date.getUTCMonth() + 1).padStart(2, "0")}` +
    `${String(date.getUTCDate()).padStart(2, "0")}` +
    `${String(date.getUTCHours()).padStart(2, "0")}` +
    `${String(date.getUTCMinutes()).padStart(2, "0")}`
  );
}

function formatUtcDay(date: Date): string {
  return (
    `${date.getUTCFullYear()}` +
    `${String(date.getUTCMonth() + 1).padStart(2, "0")}` +
    `${String(date.getUTCDate()).padStart(2, "0")}`
  );
}

function buildUtcDayPrefixes(start: Date, end: Date): string[] {
  const days: string[] = [];
  const cursor = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), start.getUTCDate()));
  const endDay = new Date(Date.UTC(end.getUTCFullYear(), end.getUTCMonth(), end.getUTCDate()));
  while (cursor.getTime() <= endDay.getTime()) {
    days.push(formatUtcDay(cursor));
    cursor.setUTCDate(cursor.getUTCDate() + 1);
  }
  return days;
}

function parseMetricKey(key: string): { minute: string; event: string; tags: Record<string, string> } | null {
  if (!key.startsWith("met:")) return null;
  const first = key.indexOf(":");
  const second = key.indexOf(":", first + 1);
  const third = key.indexOf(":", second + 1);
  if (first === -1 || second === -1 || third === -1) return null;

  const minute = key.slice(first + 1, second);
  const event = key.slice(second + 1, third);
  const tagsPart = key.slice(third + 1);
  if (!/^\d{12}$/.test(minute) || !event) return null;

  const tags: Record<string, string> = {};
  if (tagsPart && tagsPart !== "none") {
    for (const item of tagsPart.split(",")) {
      const eq = item.indexOf("=");
      if (eq <= 0) continue;
      const k = item.slice(0, eq);
      const v = item.slice(eq + 1);
      if (!k || !v) continue;
      tags[k] = v;
    }
  }
  return { minute, event, tags };
}

function minuteToIso(minute: string): string {
  if (!/^\d{12}$/.test(minute)) return "";
  const y = minute.slice(0, 4);
  const m = minute.slice(4, 6);
  const d = minute.slice(6, 8);
  const hh = minute.slice(8, 10);
  const mm = minute.slice(10, 12);
  return `${y}-${m}-${d}T${hh}:${mm}:00.000Z`;
}

async function recordSecurityEvent(
  env: Env,
  event: string,
  tags: Record<string, string | number | undefined> = {}
): Promise<void> {
  const now = new Date();
  const minuteBucket =
    `${now.getUTCFullYear()}` +
    `${String(now.getUTCMonth() + 1).padStart(2, "0")}` +
    `${String(now.getUTCDate()).padStart(2, "0")}` +
    `${String(now.getUTCHours()).padStart(2, "0")}` +
    `${String(now.getUTCMinutes()).padStart(2, "0")}`;

  const compactTags = compactMetricTags(tags);
  const tagParts = Object.entries(compactTags)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`);
  const metricKey = `met:${minuteBucket}:${event}:${tagParts.join(",") || "none"}`;

  const logPayload = {
    ts: now.toISOString(),
    event,
    ...compactTags
  };

  try {
    const currentRaw = await env.RATE_LIMIT_KV.get(metricKey);
    const current = Number(currentRaw || "0");
    const next = Number.isFinite(current) ? current + 1 : 1;
    await env.RATE_LIMIT_KV.put(metricKey, String(next), { expirationTtl: 14 * 24 * 3600 });
  } catch {
    // Keep metrics best-effort and non-blocking.
  }

  try {
    console.log(JSON.stringify(logPayload));
  } catch {
    // Logging should never fail request flow.
  }
}

function compactMetricTags(tags: Record<string, string | number | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(tags)) {
    if (value === undefined || value === null) continue;
    const k = key.replace(/[^a-z0-9_]/gi, "_").toLowerCase();
    const v = String(value).replace(/[^a-z0-9_:-]/gi, "_").toLowerCase().slice(0, 48);
    if (!k || !v) continue;
    out[k] = v;
  }
  return out;
}

function applySecurityHeaders(headers: Headers, noStore: boolean): void {
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
  headers.set(
    "Content-Security-Policy",
    "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; style-src 'self'; script-src 'self' https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; object-src 'none'"
  );
  headers.set("Cache-Control", noStore ? "no-store" : "public, max-age=300");
}
