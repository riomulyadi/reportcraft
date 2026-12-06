/**
 * ReportCraft Engine (100% Client-Side, Zero External Dependencies)
 * - HTTP & cURL Secret/PII Sanitizer
 * - Pre-Triage Anti-Slop & Web/API False-Positive Auditor (JS port of riomulyadi/bug-slop)
 * - 5-Platform Verified Report Builder
 */

export const SAMPLE_RAW_HTTP = `GET /api/v2/invoices/INV-99104 HTTP/1.1
Host: billing.acme-prod.internal
User-Agent: Mozilla/5.0
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyX2IiLCJ0ZW5hbnQiOiJ0ZW5hbnRfYiJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c
Cookie: session_id=9f8e7d6c5b4a3210fedcba9876543210; csrf_token=abcd1234efgh5678ijkl9012
X-Api-Key: demo_api_key_9f8e7d6c5b4a3210fedcba9876
Accept: application/json

HTTP/1.1 200 OK
Content-Type: application/json

{
  "invoice_id": "INV-99104",
  "tenant_id": "tenant_a",
  "owner_email": "alice.finance@acme-customer.com",
  "internal_ip": "10.24.8.112",
  "amount_usd": 4200
}`;

export const SAMPLE_SLOP_DRAFT = `# Critical CORS and Missing Security Headers Vulnerability

In today's digital landscape, crucially this devastating flaw compromises the entire CIA triad.
Moreover, malicious threat actors could potentially exploit missing CSP and Access-Control-Allow-Origin: * on GET /api/public/profile.

GET /api/public/profile HTTP/1.1
Host: api.example.test
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c

HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
Content-Type: application/json

{"success": false, "error": "unauthorized"}

Severity: Critical (CVSS 9.8)`;

export const SAMPLE_CLEAN_DRAFT = `# [BOLA] GET /api/v2/invoices/{id} allows any authenticated user to read another tenant's invoice

## Summary
The GET /api/v2/invoices/{id} endpoint verifies authentication but omits tenant ownership validation against the requested invoice ID.

## Affected Asset & Scope
- In-Scope Asset: https://api.target.example
- Endpoint: GET /api/v2/invoices/{id}

## Steps to Reproduce
1. Create two independent test accounts in separate tenants: Account A (Victim) and Account B (Attacker).
2. As Account A, create private invoice INV-99104.
3. As Account B, replay the minimal request:

GET /api/v2/invoices/INV-99104 HTTP/1.1
Host: api.target.example
Authorization: Bearer <ACCOUNT_B_REDACTED_TOKEN>
Accept: application/json

4. Expected (Control): 403 Forbidden.
5. Actual (Observed): HTTP/1.1 200 OK returning Account A's private billing JSON.

## Security Impact
Any standard authenticated user can read confidential invoice records belonging to unrelated customer tenants, crossing the multi-tenant security boundary.`;

/**
 * Sanitize raw HTTP requests, responses, cURL commands, or markdown drafts locally.
 */
export function sanitizeText(input, options = {}) {
  const {
    redactTokens = true,
    redactCookies = true,
    redactApiKeys = true,
    redactEmails = true,
    anonymizeHost = false,
    redactPrivateIps = false,
  } = options;

  let output = input;
  const counts = {
    jwt: 0,
    bearer: 0,
    cookie: 0,
    apiKey: 0,
    email: 0,
    host: 0,
    privateIp: 0,
  };

  if (redactTokens) {
    // 1. JWT anywhere
    output = output.replace(
      /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
      () => {
        counts.jwt += 1;
        return "<REDACTED_JWT>";
      }
    );

    // 2. Authorization Bearer / Basic / Token headers
    output = output.replace(
      /(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)(?!<|\[|REDACTED)[A-Za-z0-9._\-+/=]{12,}/gi,
      (_, prefix) => {
        counts.bearer += 1;
        return `${prefix}<ACCOUNT_B_REDACTED_TOKEN>`;
      }
    );
  }

  if (redactCookies) {
    // Preserve cookie names, mask every value on Cookie / Set-Cookie lines
    output = output.replace(
      /^((?:Set-)?Cookie\s*:\s*)(.+)$/gim,
      (_, prefix, rest) => {
        const parts = rest.split(";").map((part) => {
          const idx = part.indexOf("=");
          if (idx === -1) return part;
          const key = part.slice(0, idx).trim();
          const val = part.slice(idx + 1).trim();
          const metaKeys = ["path", "domain", "expires", "max-age", "samesite", "secure", "httponly"];
          if (metaKeys.includes(key.toLowerCase()) || val.startsWith("<")) {
            return part;
          }
          counts.cookie += 1;
          return ` ${key}=<REDACTED_${key.toUpperCase().replace(/[^A-Z0-9]/g, "_")}>`;
        });
        return `${prefix}${parts.join(";").trim()}`;
      }
    );
  }

  if (redactApiKeys) {
    // Named secret headers
    output = output.replace(
      /^((?:X-Api-Key|Api-Key|X-Auth-Token|X-Csrf-Token|X-Access-Token|Client-Secret)\s*:\s*)(?!<|\[|REDACTED)([^\r\n]{8,})$/gim,
      (_, prefix) => {
        counts.apiKey += 1;
        return `${prefix}<REDACTED_API_KEY>`;
      }
    );

    // Known secret prefixes (AWS, Stripe-like, GitHub, Google API)
    output = output.replace(
      /\b(?:AKIA[0-9A-Z]{16}|sk_(?:live|test)_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{30,})\b/g,
      () => {
        counts.apiKey += 1;
        return "<REDACTED_SECRET_KEY>";
      }
    );

    // JSON secret keys
    output = output.replace(
      /("(?:access_token|refresh_token|client_secret|api_key|password|secret)"\s*:\s*")([^"<]{6,})(")/gi,
      (_, p1, _val, p3) => {
        counts.apiKey += 1;
        return `${p1}<REDACTED_SECRET>${p3}`;
      }
    );
  }

  if (redactEmails) {
    output = output.replace(
      /\b([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g,
      (full, user, domain) => {
        if (domain.endsWith(".test") || domain === "example.com") return full;
        counts.email += 1;
        const u = user.length > 2 ? `${user[0]}***` : "***";
        return `${u}@redacted.example`;
      }
    );
  }

  if (anonymizeHost) {
    output = output.replace(
      /^(Host\s*:\s*)([^\r\n]+)$/gim,
      (_, prefix, hostVal) => {
        if (hostVal.trim() === "api.target.example") return `${prefix}${hostVal}`;
        counts.host += 1;
        return `${prefix}api.target.example`;
      }
    );
  }

  if (redactPrivateIps) {
    output = output.replace(
      /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g,
      () => {
        counts.privateIp += 1;
        return "<REDACTED_INTERNAL_IP>";
      }
    );
  }

  const total = Object.values(counts).reduce((a, b) => a + b, 0);
  return { output, counts, total };
}

/**
 * Convert a sanitized raw HTTP request block into a clean minimal cURL PoC command.
 */
export function httpToCurl(sanitizedText) {
  const lines = sanitizedText.replace(/\r\n/g, "\n").split("\n");
  const reqIdx = lines.findIndex((l) =>
    /^(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+\S+\s+HTTP\/[12]/i.test(l.trim())
  );
  if (reqIdx === -1) return "";

  const [method, path] = lines[reqIdx].trim().split(/\s+/);
  let host = "api.target.example";
  const headers = [];
  let bodyLines = [];
  let inBody = false;

  for (let i = reqIdx + 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (!inBody && /^HTTP\/[12]/i.test(line.trim())) break;
    if (!inBody && line.trim() === "") {
      inBody = true;
      continue;
    }
    if (!inBody) {
      const m = line.match(/^([^:]+):\s*(.*)$/);
      if (m) {
        const name = m[1].trim();
        const val = m[2].trim();
        if (name.toLowerCase() === "host") {
          host = val;
        } else if (!["content-length", "connection", "accept-encoding"].includes(name.toLowerCase())) {
          headers.push(`  -H "${name}: ${val.replace(/"/g, '\\"')}"`);
        }
      }
    } else {
      if (/^HTTP\/[12]/i.test(line.trim())) break;
      bodyLines.push(line);
    }
  }

  const body = bodyLines.join("\n").trim();
  const cmdParts = [`curl -sS -X ${method.toUpperCase()} "https://${host}${path}"`, ...headers];
  if (body) {
    cmdParts.push(`  -d '${body.replace(/'/g, "'\\''")}'`);
  }
  return cmdParts.join(" \\\n");
}

/**
 * Deterministic JS port of riomulyadi/bug-slop check_slop.py
 */
const AI_SLOP_PHRASES = [
  [
    /\b(in today'?s (digital|modern|evolving) landscape|foundational (integrity|security posture)|catastrophic compromise|devastating (flaw|vulnerability|impact))\b/i,
    "Melodramatic AI-slop phrasing detected; replace with concise factual impact.",
  ],
  [
    /\b(crucially|moreover|furthermore|it is imperative that|delve into|robust security posture|holistic remediation)\b/i,
    "Generic LLM prose filler detected; strip fluff to avoid triager AI-slop fatigue.",
  ],
  [
    /\b(malicious (threat )?actors? could potentially|could theoretically allow an attacker|in theory,? an attacker)\b/i,
    "Speculative/theoretical impact phrasing detected; state only directly demonstrated behavior.",
  ],
  [
    /\b(compromis(e|ing) the (entire )?(CIA triad|confidentiality,? integrity,? and availability))\b/i,
    "Textbook CIA-triad boilerplate detected; describe the exact concrete asset/action affected.",
  ],
];

const NOISE_PATTERNS = [
  [
    "NOISE_HEADERS_ONLY",
    /\b(missing (security )?headers?|missing (csp|hsts|x-frame-options|x-content-type-options)|strict-transport-security (is )?missing)\b/i,
    "Missing security headers alone are almost universally out-of-scope / Informative unless chained into a demonstrated exploit.",
  ],
  [
    "NOISE_SELF_XSS",
    /\bself[- ]?xss\b/i,
    "Self-XSS mentioned; without a verified delivery chain, triagers close as N/A.",
  ],
  [
    "NOISE_INTROSPECTION_ONLY",
    /\bgraphql introspection (is )?(enabled|exposed|accessible)\b/i,
    "GraphQL introspection alone is typically Informative unless paired with an actual authz/data-leak flaw.",
  ],
  [
    "NOISE_BANNER_DISCLOSURE",
    /\b(server (header|banner|version) disclosure|outdated (jquery|library|nginx|apache) version)\b/i,
    "Version/banner disclosure alone without a reachable exploit is typically Informative/N/A.",
  ],
  [
    "NOISE_EMAIL_DNS_CONFIG",
    /\b(missing (spf|dmarc|dkim)|email spoofing due to (missing )?(spf|dmarc))\b/i,
    "SPF/DKIM/DMARC issues are excluded by nearly all modern VRP/HackerOne policies.",
  ],
];

const SECRET_CHECKS = [
  [
    "SECRET_JWT",
    /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
    "Unredacted JWT token detected. Redact before submitting or sharing.",
  ],
  [
    "SECRET_BEARER",
    /authorization\s*:\s*bearer\s+(?!<|\[|REDACTED|TOKEN|EXAMPLE|YOUR_)[A-Za-z0-9._\-]{16,}/i,
    "Unredacted Authorization Bearer token detected.",
  ],
  [
    "SECRET_COOKIE",
    /^cookie\s*:\s*.*(?:session|sid|token|auth|jwt|connect\.sid)=[A-Za-z0-9%._\-]{12,}/im,
    "Potentially live session Cookie header detected.",
  ],
  [
    "SECRET_AWS_KEY",
    /\bAKIA[0-9A-Z]{16}\b/,
    "Unredacted AWS Access Key ID detected.",
  ],
  [
    "SECRET_GENERIC_KEY",
    /\b(?:sk_live_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{30,})\b/,
    "Unredacted API key/token detected.",
  ],
];

export function auditDraft(text, platform = "hackerone") {
  const alerts = [];
  if (!text || !text.trim()) {
    return { verdict: "EMPTY", alerts: [], stats: { blockers: 0, highs: 0, mediums: 0, redactions: 0 } };
  }

  const lower = text.toLowerCase();

  // 1. Evidence completeness
  if (!/(steps to reproduce|reproduction|poc|proof of concept|langkah reproduksi)/i.test(lower)) {
    alerts.push({
      severity: "BLOCKER",
      code: "MISSING_REPRO_SECTION",
      message: "No clear Steps to Reproduce / PoC section detected.",
      evidence: "-",
    });
  }

  if (!/(\b(GET|POST|PUT|PATCH|DELETE|OPTIONS)\s+\/[^\s]*|\bcurl\s+-|HTTP\/[12](?:\.[01])?\s+[1-5]\d\d)/.test(text)) {
    alerts.push({
      severity: "HIGH",
      code: "MISSING_RAW_HTTP_OR_POC",
      message: "No raw HTTP request/response or curl command detected; attach verbatim observed evidence.",
      evidence: "-",
    });
  }

  if (!/(impact|dampak|security boundary|batas keamanan)/i.test(lower)) {
    alerts.push({
      severity: "MEDIUM",
      code: "MISSING_IMPACT_SECTION",
      message: "No explicit Security Impact section detected.",
      evidence: "-",
    });
  }

  // Soft-200 JSON error trap
  if (/HTTP\/[12](?:\.[01])?\s+200|\b200\s+OK\b/i.test(text)) {
    const softErr = text.match(
      /("\s*(?:error|err|message|status)\s*"\s*:\s*"[^"]*(?:unauthori[sz]ed|forbidden|denied|invalid|failed)[^"]*"|"\s*(?:success|ok|authorized)\s*"\s*:\s*false)/i
    );
    if (softErr) {
      alerts.push({
        severity: "BLOCKER",
        code: "FP_SOFT_200_ERROR",
        message: "HTTP 200 OK appears alongside a JSON error/denial payload; verify backend did not reject the request.",
        evidence: softErr[0].slice(0, 72),
      });
    }
  }

  // 2. Noise & Web/API FP traps
  for (const [code, regex, msg] of NOISE_PATTERNS) {
    const m = text.match(regex);
    if (m) {
      const hasChain = /(chain(ed|ing)?|combined with|account takeover|steal|exfiltrat)/i.test(lower);
      alerts.push({
        severity: hasChain ? "MEDIUM" : "HIGH",
        code,
        message: msg,
        evidence: m[0].slice(0, 72),
      });
    }
  }

  // BOLA / IDOR Two-Account Rule
  if (/\b(bola|idor|broken object level|insecure direct object)\b/i.test(lower)) {
    const twoAcct = /(account\s*[ab12]|user\s*[ab12]|victim|second account|akun\s*[ab12]|dua akun|tenant\s*[ab12])/i.test(lower);
    if (!twoAcct) {
      alerts.push({
        severity: "BLOCKER",
        code: "FP_BOLA_SINGLE_ACCOUNT",
        message: "BOLA/IDOR claim without Two-Account proof (Account A vs Account B / cross-tenant baseline).",
        evidence: "-",
      });
    }
  }

  // CORS traps
  if (/\b(cors|cross-origin resource sharing|access-control-allow-origin)\b/i.test(lower)) {
    const hasWildcard = /access-control-allow-origin\s*:\s*\*/i.test(lower);
    const hasAcac = /access-control-allow-credentials\s*:\s*true/i.test(lower);
    if (hasWildcard && !hasAcac) {
      alerts.push({
        severity: "BLOCKER",
        code: "FP_CORS_WILDCARD_NO_CREDS",
        message: "CORS shows Access-Control-Allow-Origin: * without credentials; public wildcard CORS is not a vulnerability.",
        evidence: "Access-Control-Allow-Origin: *",
      });
    } else if (hasWildcard && hasAcac) {
      alerts.push({
        severity: "BLOCKER",
        code: "FP_CORS_WILDCARD_WITH_CREDS_SPEC",
        message: "Browsers block ACAO: * combined with ACAC: true per Fetch spec; check if Origin reflection actually occurs.",
        evidence: "ACAO: * + ACAC: true",
      });
    } else if (!hasAcac) {
      alerts.push({
        severity: "HIGH",
        code: "FP_CORS_MISSING_ACAC",
        message: "CORS draft omits Access-Control-Allow-Credentials: true; authenticated responses cannot be read cross-origin.",
        evidence: "-",
      });
    }
  }

  // SSRF blind external only
  if (/\b(ssrf|server-side request forgery)\b/i.test(lower)) {
    const hasExt = /(burp collaborator|interactsh|webhook\.site|oast\.|requestbin|dns (ping|callback|lookup))/i.test(lower);
    const hasInt = /(169\.254\.169\.254|127\.0\.0\.1|localhost|internal|metadata\.google|10\.\d+\.\d+\.\d+|192\.168\.|allowlist bypass)/i.test(lower);
    if (hasExt && !hasInt) {
      alerts.push({
        severity: "HIGH",
        code: "FP_SSRF_BLIND_EXTERNAL_ONLY",
        message: "SSRF mentions external OOB pingback without internal reachability or allowlist bypass proof.",
        evidence: "-",
      });
    }
  }

  // Mass Assignment / Race Condition state diff
  if (/\b(mass assignment|race condition|toctou)\b/i.test(lower)) {
    const hasDiff = /(before[\s\S]*after|sebelum[\s\S]*sesudah|persisted|balance|quota|applied twice|subsequent get|state changed)/i.test(lower);
    if (!hasDiff) {
      alerts.push({
        severity: "HIGH",
        code: "FP_UNVERIFIED_STATE_MUTATION",
        message: "Mass Assignment / Race Condition without before-and-after server state verification.",
        evidence: "-",
      });
    }
  }

  // Rate limit low-impact check
  if (/\b(missing rate limit|no rate limit|lack of rate limit|rate[- ]limiting)\b/i.test(lower)) {
    const hasHighVal = /\b(otp|2fa|mfa|pin|verification code|password reset token|coupon|voucher)\b/i.test(lower);
    if (!hasHighVal) {
      alerts.push({
        severity: "HIGH",
        code: "FP_RATELIMIT_LOW_IMPACT",
        message: "Rate-limit claim without a high-value abuse target (OTP/MFA/reset token) is commonly closed as Informative.",
        evidence: "-",
      });
    }
  }

  // Platform rules
  if (platform === "msrc" && !/(security boundary|elevation of privilege|cross-tenant|rce|servicing)/i.test(lower)) {
    alerts.push({
      severity: "MEDIUM",
      code: "PLATFORM_MSRC_BOUNDARY",
      message: "MSRC requires naming the explicit Microsoft Security Boundary violated.",
      evidence: "-",
    });
  } else if (platform === "google" && /\b(acquired|acquisition)\b/i.test(lower)) {
    alerts.push({
      severity: "MEDIUM",
      code: "PLATFORM_GOOGLE_BLACKOUT",
      message: "Confirm the asset is not inside Google VRP's 6-month acquisition blackout.",
      evidence: "-",
    });
  } else if (platform === "apple" && !/(ios|ipados|macos|safari|icloud|version|build|latest)/i.test(lower)) {
    alerts.push({
      severity: "MEDIUM",
      code: "PLATFORM_APPLE_BUILD_STATE",
      message: "Apple Security Bounty expects exact latest OS/client build/version metadata.",
      evidence: "-",
    });
  }

  // Severity inflation
  if (/\b(cvss\s*:?\s*(?:9\.\d|10\.0)|severity\s*:?\s*critical)\b/i.test(lower)) {
    const hasCrit = /(rce|remote code execution|account takeover|ato|sql injection|sqli|cross-tenant|admin takeover|arbitrary file read)/i.test(lower);
    if (!hasCrit) {
      alerts.push({
        severity: "MEDIUM",
        code: "SEVERITY_INFLATION_RISK",
        message: "Claims Critical / CVSS 9.0+ without a corresponding critical impact class.",
        evidence: "-",
      });
    }
  }

  // 3. AI-slop prose
  let slopHits = 0;
  for (const [regex, msg] of AI_SLOP_PHRASES) {
    const m = text.match(regex);
    if (m) {
      slopHits += 1;
      alerts.push({
        severity: "MEDIUM",
        code: "AI_SLOP_PROSE",
        message: msg,
        evidence: m[0].slice(0, 72),
      });
    }
  }
  if (slopHits >= 3) {
    alerts.push({
      severity: "HIGH",
      code: "AI_SLOP_DENSITY",
      message: `Detected ${slopHits} AI-slop prose patterns; rewrite in terse factual style.`,
      evidence: "-",
    });
  }

  // 4. Secret leak checks
  for (const [code, regex, msg] of SECRET_CHECKS) {
    const m = text.match(regex);
    if (m) {
      const found = m[0].trim();
      const masked = found.length > 22 ? `${found.slice(0, 18)}...[REDACTED]` : "[MATCHED]";
      alerts.push({
        severity: "REDACTION",
        code,
        message: msg,
        evidence: masked,
      });
    }
  }

  const stats = {
    blockers: alerts.filter((a) => a.severity === "BLOCKER").length,
    highs: alerts.filter((a) => a.severity === "HIGH").length,
    mediums: alerts.filter((a) => a.severity === "MEDIUM").length,
    redactions: alerts.filter((a) => a.severity === "REDACTION").length,
  };

  let verdict = "READY_FOR_HUMAN_REVIEW";
  if (stats.blockers > 0 || stats.highs >= 2) {
    verdict = "REJECT_SLOP";
  } else if (stats.highs > 0 || stats.redactions > 0 || stats.mediums >= 2) {
    verdict = "NEEDS_VERIFICATION";
  }

  return { verdict, alerts, stats };
}

/**
 * Generate clean anti-slop Markdown report for any of the 5 supported platforms.
 */
export function buildReportMarkdown(fields) {
  const {
    platform,
    bugClass,
    endpoint,
    host,
    attackerRole,
    concreteImpact,
    controlExpected,
    actualObserved,
    rawHttp,
    boundary,
  } = fields;

  const cleanHttp = rawHttp.trim()
    ? sanitizeText(rawHttp, { redactTokens: true, redactCookies: true, redactApiKeys: true, redactEmails: true }).output
    : `${endpoint || "GET /api/v2/resource/<ID_A>"} HTTP/1.1\nHost: ${host || "api.target.example"}\nAuthorization: Bearer <ACCOUNT_B_REDACTED_TOKEN>`;

  const cls = bugClass || "BOLA";
  const ep = endpoint || "GET /api/v2/invoices/{id}";
  const h = host || "api.target.example";
  const role = attackerRole || "any standard authenticated user";
  const impact = concreteImpact || "read private records belonging to another tenant";
  const ctrl = controlExpected || "403 Forbidden (Account B does not own Account A's resource)";
  const obs = actualObserved || "HTTP/1.1 200 OK returning Account A's private JSON fields";
  const bnd = boundary || "multi-tenant isolation security boundary";
  const today = new Date().toISOString().slice(0, 10);

  if (platform === "vdp-id") {
    return `# [${cls}] Endpoint ${ep} Memungkinkan ${role} untuk ${impact}

## 1. Ringkasan Eksekutif
Ditemukan celah keamanan pada endpoint \`${ep}\` di \`https://${h}\` yang memungkinkan ${role} untuk ${impact}, melanggar ${bnd}. Seluruh pengujian dilakukan secara aman dan non-destruktif menggunakan dua akun uji milik peneliti.

## 2. Detail Aset
- **Domain:** \`https://${h}\`
- **Endpoint:** \`${ep}\`
- **Tanggal Verifikasi:** \`${today}\`

## 3. Langkah Reproduksi (Minimal & Deterministik)
1. Siapkan dua akun uji independen: **Akun A (Pemilik Data)** dan **Akun B (Penguji)** tanpa relasi berbagi akses.
2. Melalui **Akun A**, buat atau catat identifier objek privat (\`<ID_AKUN_A>\`).
3. Melalui **Akun B**, kirim permintaan HTTP minimal berikut (kredensial telah disensor):

\`\`\`http
${cleanHttp}
\`\`\`

4. **Kontrol (Diharapkan):** ${ctrl}
5. **Aktual (Teramati):** ${obs}

## 4. Dampak Keamanan & Bisnis
${role} dapat ${impact} lintas akun/tenant secara langsung, melanggar ${bnd}.

## 5. Rekomendasi Perbaikan
Terapkan pemeriksaan otorisasi kepemilikan objek (*server-side object/tenant ownership check*) berdasarkan identitas sesi aktif sebelum mengembalikan atau memodifikasi data.`;
  }

  if (platform === "msrc") {
    return `# [${cls}] ${ep} violates ${bnd}

## Security Boundary & Servicing Summary
- **Affected Host / Service:** \`https://${h}\`
- **Endpoint / Component:** \`${ep}\`
- **Security Boundary Crossed:** ${bnd}
- **Verified Date:** \`${today}\`

## Root Cause (Observed)
\`${ep}\` validates caller authentication but omits server-side ownership/scope verification, allowing ${role} to ${impact}.

## Deterministic Reproduction
1. Provision two isolated test accounts/tenants: **Account A (Victim)** and **Account B (Attacker)** with zero shared RBAC roles.
2. As **Account A**, create a private resource (\`<ID_A>\`) and confirm baseline access succeeds.
3. As **Account B**, send the minimal sanitized request:

\`\`\`http
${cleanHttp}
\`\`\`

4. **Expected (Control):** ${ctrl}
5. **Actual (Observed):** ${obs}

## Impact Assessment
This finding crosses the ${bnd}, allowing ${role} to ${impact} across isolated tenants without user interaction.`;
  }

  if (platform === "google") {
    return `# [${cls}] ${bnd} bypass in ${ep}

## Overview
- **Affected Endpoint:** \`https://${h}\` — \`${ep}\`
- **Trust Boundary Crossed:** ${bnd}
- **Reproducibility:** Consistent from a clean session (\`${today}\`)

## Attack Scenario
${role} can ${impact} without unrealistic preconditions.

## Minimal Reproduction Steps
1. Prepare two separate test accounts: **Account A** and **Account B** with default permissions.
2. In **Account A**, create a private resource (\`<ID_A>\`).
3. In **Account B**, replay the minimal sanitized request:

\`\`\`http
${cleanHttp}
\`\`\`

4. **Expected (Control):** ${ctrl}
5. **Observed:** ${obs}

## Security Impact
Allows ${role} to ${impact}, crossing the ${bnd}.`;
  }

  if (platform === "apple") {
    return `# [${cls}] ${bnd} issue in ${ep}

## Environment & Target Authenticity
- **Service / Host:** \`https://${h}\`
- **Endpoint:** \`${ep}\`
- **Verified Build / Date:** Latest production release (\`${today}\` UTC)
- **Test Accounts:** Two independent test accounts (**Account A** and **Account B**) with sharing disabled

## Summary
\`${ep}\` allows ${role} to ${impact}, crossing the ${bnd}.

## Deterministic Proof of Concept
1. In **Account A** (clean session), create private item \`<ID_A>\` and confirm sharing is OFF.
2. In **Account B** (isolated session), replay the sanitized request:

\`\`\`http
${cleanHttp}
\`\`\`

3. **Expected (Control):** ${ctrl}
4. **Observed:** ${obs}

## Security Impact
Enables ${role} to ${impact} across isolated accounts, violating ${bnd}.`;
  }

  // Default: HackerOne
  return `# [${cls}] ${ep} allows ${role} to ${impact}

## Summary
\`${ep}\` validates authentication but omits server-side ownership checks, allowing ${role} to ${impact} across the ${bnd}.

## Affected Asset & Scope
- **In-Scope Asset:** \`https://${h}\`
- **Endpoint:** \`${ep}\`
- **Tested On:** \`${today}\`

## Preconditions
- Independent authenticated test account (**Account B**) with no shared permissions to **Account A**.

## Steps to Reproduce
1. Create two independent test accounts: **Account A (Victim)** and **Account B (Attacker)**.
2. As **Account A**, create a private resource (\`<ID_A>\`).
3. As **Account B**, send the minimal sanitized request:

\`\`\`http
${cleanHttp}
\`\`\`

4. **Expected (Control):** ${ctrl}
5. **Actual (Observed):** ${obs}

## Security Impact
${role} can ${impact}, directly violating the ${bnd}.

## Suggested Remediation
Enforce server-side object and tenant ownership verification against the authenticated session subject before returning or mutating records.`;
}
