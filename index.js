// =========================
// vercel-xhttp-relay (Clean Architecture - Hardened)
// =========================

export const config = { runtime: "edge" };

// =========================
// ENV CONFIG
// =========================
const ENV = {
  TARGET_BASE: (process.env.TARGET_DOMAIN || "").replace(/\/$/, ""),
  SECRET: process.env.RELAY_SECRET || "",
  TIMEOUT_MS: 15000
};

// =========================
// CONSTANTS
// =========================
const STRIP_HEADERS = new Set([
  "host","connection","keep-alive","proxy-authenticate","proxy-authorization",
  "te","trailer","transfer-encoding","upgrade",
  "forwarded","x-forwarded-host","x-forwarded-proto","x-forwarded-port"
]);

// =========================
// UTIL: VALIDATION
// =========================
function validateConfig() {
  if (!ENV.TARGET_BASE || !ENV.TARGET_BASE.startsWith("https://")) {
    throw new Error("Invalid TARGET_DOMAIN");
  }
}

function isAuthorized(req) {
  if (!ENV.SECRET) return true;
  return req.headers.get("x-relay-secret") === ENV.SECRET;
}

// =========================
// UTIL: URL BUILDER (fast path)
// =========================
function buildTargetUrl(reqUrl) {
  const pathStart = reqUrl.indexOf("/", 8);
  return pathStart === -1
    ? ENV.TARGET_BASE + "/"
    : ENV.TARGET_BASE + reqUrl.slice(pathStart);
}

// =========================
// UTIL: HEADER SANITIZER
// =========================
function sanitizeHeaders(reqHeaders) {
  const out = new Headers();
  let clientIp = null;

  for (const [k, v] of reqHeaders) {
    const key = k.toLowerCase();

    if (STRIP_HEADERS.has(key)) continue;
    if (key.startsWith("x-vercel-")) continue;

    // sensitive headers
    if (key === "authorization" || key === "cookie") continue;

    if (key === "x-real-ip") {
      clientIp = v;
      continue;
    }

    if (key === "x-forwarded-for") {
      if (!clientIp) clientIp = v;
      continue;
    }

    out.set(k, v);
  }

  if (clientIp) {
    const existing = out.get("x-forwarded-for");
    out.set(
      "x-forwarded-for",
      existing ? `${existing}, ${clientIp}` : clientIp
    );
  }

  return out;
}

// =========================
// UTIL: TIMEOUT WRAPPER
// =========================
function createTimeoutSignal(ms) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), ms);
  return { controller, id };
}

// =========================
// UTIL: RESPONSE BUILDER
// =========================
function buildResponse(res) {
  const headers = new Headers(res.headers);

  // remove unsafe headers
  headers.delete("set-cookie");

  return new Response(res.body, {
    status: res.status,
    headers
  });
}

function errorResponse(status, message, detail = null) {
  return new Response(
    JSON.stringify({ error: message, detail }),
    {
      status,
      headers: { "content-type": "application/json" }
    }
  );
}

// =========================
// MAIN HANDLER
// =========================
export default async function handler(req) {
  try {
    validateConfig();

    if (!isAuthorized(req)) {
      return errorResponse(403, "Forbidden");
    }

    const targetUrl = buildTargetUrl(req.url);
    const headers = sanitizeHeaders(req.headers);

    const { controller, id } = createTimeoutSignal(ENV.TIMEOUT_MS);

    const res = await fetch(targetUrl, {
      method: req.method,
      headers,
      body: req.method !== "GET" && req.method !== "HEAD" ? req.body : undefined,
      redirect: "manual",
      signal: controller.signal
    });

    clearTimeout(id);

    return buildResponse(res);

  } catch (err) {
    return errorResponse(502, "Bad Gateway", String(err));
  }
}

// =========================
// vercel.json
// =========================
// {
//   "routes": [
//     { "src": "/(.*)", "dest": "/api/index" }
//   ]
// }

// =========================
// package.json
// =========================
// {
//   "name": "vercel-xhttp-relay-clean",
//   "version": "2.0.0",
//   "private": true,
//   "engines": {
//     "node": ">=18"
//   }
// }

// =========================
// NOTES
// =========================
// - Architecture is modular (validation, headers, proxy, response)
// - Safe defaults applied
// - Ready for extension (rate limit, logging, metrics)
// - No external dependencies
