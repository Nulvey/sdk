"use strict";
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// packages/sdk/src/index.ts
var index_exports = {};
__export(index_exports, {
  DEFAULT_BASE_URL: () => DEFAULT_BASE_URL,
  Nulvey: () => Nulvey,
  default: () => index_default,
  verifyWebhookSignature: () => verifyWebhookSignature
});
module.exports = __toCommonJS(index_exports);
var DEFAULT_BASE_URL = "https://nulvey-api.nexatools.in";
var DEFAULT_TIMEOUT_MS = 15e3;
var MAX_BATCH_SIZE = 100;
var IDEMPOTENCY_KEY_RE = /^[\x21-\x7E]{1,256}$/;
var API_KEY_REDACTION_RE = /\b(nv|re|zk|nx|priv)_(?:(?:live|test)_)?[A-Za-z0-9_-]{8,}\b/gi;
var WHSEC_REDACTION_RE = /\bwhsec_[A-Za-z0-9_-]+\b/gi;
var BEARER_REDACTION_RE = /Bearer\s+[A-Za-z0-9._~+/=-]+/gi;
function redactSecrets(input) {
  return String(input || "").replace(BEARER_REDACTION_RE, "Bearer [REDACTED]").replace(WHSEC_REDACTION_RE, "whsec_[REDACTED]").replace(API_KEY_REDACTION_RE, "$1_[REDACTED]");
}
function validationError(message, name = "validation_error", statusCode = 400) {
  return {
    data: null,
    error: { statusCode, name, message: redactSecrets(message) },
    headers: {}
  };
}
function resolveBaseUrl(raw) {
  const candidate = (raw || DEFAULT_BASE_URL).trim().replace(/\/+$/, "");
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error(`Invalid Nulvey baseUrl: "${redactSecrets(candidate)}"`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Nulvey baseUrl must not contain embedded credentials.");
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === "localhost" || host === "127.0.0.1" || host === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLocal)) {
    throw new Error("Nulvey baseUrl must use HTTPS (HTTP is only allowed for localhost/127.0.0.1).");
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, "");
}
function encodeSegmentSafe(value, label) {
  const clean = String(value ?? "").trim();
  if (!clean || clean.length > 256 || clean === "." || clean === ".." || clean.includes("/") || clean.includes("\\") || clean.includes("..") || clean.includes("?") || clean.includes("#") || /[\x00-\x1f\x7f]/.test(clean)) {
    return { ok: false, message: `Invalid ${label}: contains disallowed path characters.` };
  }
  return { ok: true, value: encodeURIComponent(clean) };
}
function buildQuery(params) {
  if (!params) return "";
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== void 0 && v !== null && String(v) !== "") {
      sp.set(k, String(v));
    }
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : "";
}
function readEnvApiKey() {
  try {
    const p = globalThis.process;
    return String(p?.env?.NULVEY_API_KEY || "").trim();
  } catch {
    return "";
  }
}
function toHex(bytes) {
  const arr = new Uint8Array(bytes);
  let out = "";
  for (let i = 0; i < arr.length; i += 1) {
    out += arr[i].toString(16).padStart(2, "0");
  }
  return out;
}
function constantTimeEqualHex(a, b) {
  if (a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}
function headersToRecord(headers) {
  const out = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}
async function verifyWebhookSignature(params) {
  const header = String(params.header || "").trim();
  const secret = String(params.secret || "").trim();
  const tolerance = params.toleranceSeconds ?? 300;
  if (!header || !secret || !Number.isFinite(tolerance) || tolerance < 0) return false;
  let timestampStr = "";
  let timestampCount = 0;
  const signatures = [];
  for (const part of header.split(",")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key === "t") {
      timestampCount += 1;
      if (!timestampStr) timestampStr = val;
    } else if (key === "v1" && val) {
      signatures.push(val.toLowerCase());
    }
  }
  if (timestampCount !== 1 || !/^\d{1,12}$/.test(timestampStr)) {
    return false;
  }
  const ts = Number(timestampStr);
  if (!Number.isSafeInteger(ts) || ts <= 0 || signatures.length === 0) {
    return false;
  }
  const validSigs = signatures.filter((s) => /^[0-9a-f]{64}$/.test(s));
  if (validSigs.length === 0) return false;
  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1e3);
  if (!Number.isFinite(nowSec) || Math.abs(nowSec - ts) > tolerance) {
    return false;
  }
  const enc = new TextEncoder();
  const prefixBytes = enc.encode(`${ts}.`);
  const payloadBytes = params.payload instanceof Uint8Array ? params.payload : enc.encode(String(params.payload ?? ""));
  const message = new Uint8Array(prefixBytes.length + payloadBytes.length);
  message.set(prefixBytes, 0);
  message.set(payloadBytes, prefixBytes.length);
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const mac = await globalThis.crypto.subtle.sign("HMAC", cryptoKey, message);
  const expectedHex = toHex(mac);
  let matched = 0;
  for (const candidate of validSigs) {
    matched |= constantTimeEqualHex(expectedHex, candidate) ? 1 : 0;
  }
  return matched === 1;
}
var Nulvey = class {
  apiKey;
  baseUrl;
  fetchImpl;
  timeoutMs;
  defaultHeaders;
  emails;
  batch;
  domains;
  apiKeys;
  webhooks;
  audiences;
  segments;
  contacts;
  broadcasts;
  suppressions;
  templates;
  logs;
  vault;
  constructor(apiKey, options = {}) {
    this.apiKey = (apiKey ?? readEnvApiKey()).trim();
    this.baseUrl = resolveBaseUrl(options.baseUrl);
    const f = options.fetch ?? globalThis.fetch;
    if (typeof f !== "function") {
      throw new Error("Global fetch is unavailable. Pass options.fetch or use Node.js 18+.");
    }
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > 2147483647) {
      throw new Error("Nulvey timeoutMs must be a positive finite number up to 2147483647.");
    }
    this.fetchImpl = f;
    this.timeoutMs = timeoutMs;
    this.defaultHeaders = options.headers;
    this.emails = {
      send: (payload, reqOpts) => this.request("POST", "/v1/emails", payload, reqOpts),
      list: (params) => this.request("GET", `/v1/emails${buildQuery(params)}`),
      get: (id) => this.requestSeg("GET", "/v1/emails/", id, "email id"),
      update: (id, payload) => this.requestSeg("PATCH", "/v1/emails/", id, "email id", "", payload),
      cancel: (id) => this.requestSeg("POST", "/v1/emails/", id, "email id", "/cancel"),
      analyze: (payload) => this.request("POST", "/v1/emails/analyze", payload),
      metrics: (params) => this.request("GET", `/v1/emails/metrics${buildQuery(params)}`)
    };
    this.batch = {
      send: async (emails, reqOpts) => {
        if (!Array.isArray(emails) || emails.length === 0) {
          return validationError("Batch must contain at least 1 email.");
        }
        if (emails.length > MAX_BATCH_SIZE) {
          return validationError(`Batch cannot exceed ${MAX_BATCH_SIZE} emails.`);
        }
        return this.request("POST", "/v1/emails/batch", emails, reqOpts);
      }
    };
    this.domains = {
      list: (params) => this.request("GET", `/v1/domains${buildQuery(params)}`),
      create: (payload) => this.request("POST", "/v1/domains", payload),
      get: (id) => this.requestSeg("GET", "/v1/domains/", id, "domain id"),
      update: (id, payload) => this.requestSeg("PATCH", "/v1/domains/", id, "domain id", "", payload),
      verify: (id) => this.requestSeg("POST", "/v1/domains/", id, "domain id", "/verify"),
      recommendations: (id) => this.requestSeg("GET", "/v1/domains/", id, "domain id", "/recommendations"),
      forceRefreshDns: (id) => this.requestSeg("POST", "/v1/domains/", id, "domain id", "/force-refresh-dns"),
      remove: (id) => this.requestSeg("DELETE", "/v1/domains/", id, "domain id")
    };
    this.apiKeys = {
      list: (params) => this.request("GET", `/v1/api-keys${buildQuery(params)}`),
      create: (payload) => this.request("POST", "/v1/api-keys", payload),
      rename: (id, name) => this.requestSeg("PATCH", "/v1/api-keys/", id, "api key id", "", { name }),
      update: (id, payload) => this.requestSeg("PATCH", "/v1/api-keys/", id, "api key id", "", { name: payload.name }),
      rotate: (id) => this.requestSeg("POST", "/v1/api-keys/", id, "api key id", "/rotate"),
      remove: (id) => this.requestSeg("DELETE", "/v1/api-keys/", id, "api key id")
    };
    this.webhooks = {
      list: (params) => this.request("GET", `/v1/webhooks${buildQuery(params)}`),
      create: (payload) => this.request("POST", "/v1/webhooks", payload),
      get: (id) => this.requestSeg("GET", "/v1/webhooks/", id, "webhook id"),
      update: (id, payload) => this.requestSeg("PATCH", "/v1/webhooks/", id, "webhook id", "", payload),
      remove: (id) => this.requestSeg("DELETE", "/v1/webhooks/", id, "webhook id"),
      test: (id) => this.requestSeg("POST", "/v1/webhooks/", id, "webhook id", "/test"),
      deliveries: (id, params) => this.requestSeg(
        "GET",
        "/v1/webhooks/",
        id,
        "webhook id",
        `/deliveries${buildQuery(params)}`
      ),
      replay: async (id, deliveryId) => {
        const w = encodeSegmentSafe(id, "webhook id");
        if (!w.ok) return validationError(w.message);
        const d = encodeSegmentSafe(deliveryId, "delivery id");
        if (!d.ok) return validationError(d.message);
        return this.request("POST", `/v1/webhooks/${w.value}/deliveries/${d.value}/replay`);
      },
      verifySignature: verifyWebhookSignature
    };
    const collection = {
      list: (params) => this.request(
        "GET",
        `/v1/audiences${buildQuery(params)}`
      ),
      create: (payload) => this.request("POST", "/v1/audiences", payload),
      get: (id) => this.requestSeg("GET", "/v1/audiences/", id, "audience id"),
      remove: (id) => this.requestSeg("DELETE", "/v1/audiences/", id, "audience id")
    };
    this.audiences = collection;
    this.segments = collection;
    this.contacts = {
      list: (audienceId, params) => this.requestSeg(
        "GET",
        "/v1/audiences/",
        audienceId,
        "audience id",
        `/contacts${buildQuery(params)}`
      ),
      create: (audienceId, payload) => this.requestSeg("POST", "/v1/audiences/", audienceId, "audience id", "/contacts", payload),
      get: async (audienceId, idOrEmail) => {
        const a = encodeSegmentSafe(audienceId, "audience id");
        if (!a.ok) return validationError(a.message);
        const c = encodeSegmentSafe(idOrEmail, "contact id or email");
        if (!c.ok) return validationError(c.message);
        return this.request("GET", `/v1/audiences/${a.value}/contacts/${c.value}`);
      },
      update: async (audienceId, idOrEmail, payload) => {
        const a = encodeSegmentSafe(audienceId, "audience id");
        if (!a.ok) return validationError(a.message);
        const c = encodeSegmentSafe(idOrEmail, "contact id or email");
        if (!c.ok) return validationError(c.message);
        return this.request("PATCH", `/v1/audiences/${a.value}/contacts/${c.value}`, payload);
      },
      remove: async (audienceId, idOrEmail) => {
        const a = encodeSegmentSafe(audienceId, "audience id");
        if (!a.ok) return validationError(a.message);
        const c = encodeSegmentSafe(idOrEmail, "contact id or email");
        if (!c.ok) return validationError(c.message);
        return this.request("DELETE", `/v1/audiences/${a.value}/contacts/${c.value}`);
      }
    };
    this.broadcasts = {
      list: (params) => this.request("GET", `/v1/broadcasts${buildQuery(params)}`),
      create: (payload) => this.request("POST", "/v1/broadcasts", payload),
      get: (id) => this.requestSeg("GET", "/v1/broadcasts/", id, "broadcast id"),
      update: (id, payload) => this.requestSeg("PATCH", "/v1/broadcasts/", id, "broadcast id", "", payload),
      send: (id) => this.requestSeg("POST", "/v1/broadcasts/", id, "broadcast id", "/send"),
      remove: (id) => this.requestSeg("DELETE", "/v1/broadcasts/", id, "broadcast id")
    };
    this.suppressions = {
      list: (params) => this.request("GET", `/v1/suppressions${buildQuery(params)}`),
      create: (payload) => this.request("POST", "/v1/suppressions", payload),
      remove: (email) => this.requestSeg("DELETE", "/v1/suppressions/", email, "email")
    };
    this.templates = {
      list: (params) => this.request("GET", `/v1/templates${buildQuery(params)}`),
      get: (slug) => this.requestSeg("GET", "/v1/templates/", slug, "template slug"),
      render: (slug, variables, opts) => this.requestSeg("POST", "/v1/templates/", slug, "template slug", "/render", {
        variables,
        ...opts?.from ? { from: opts.from } : {},
        ...opts?.format ? { format: opts.format } : {}
      })
    };
    this.logs = {
      list: (params) => this.request("GET", `/v1/logs${buildQuery(params)}`),
      purge: () => this.request("DELETE", "/v1/logs/purge")
    };
    this.vault = {
      peek: (vaultId) => this.requestSeg("GET", "/v1/vault/", vaultId, "vault id", "?peek=1", void 0, {
        omitAuth: true
      }),
      reveal: (vaultId) => this.requestSeg("POST", "/v1/vault/", vaultId, "vault id", "/reveal", void 0, {
        omitAuth: true
      }),
      revoke: (vaultId) => this.requestSeg("DELETE", "/v1/vault/", vaultId, "vault id")
    };
  }
  async requestSeg(method, prefix, segment, label, suffix = "", body, options) {
    const encoded = encodeSegmentSafe(segment, label);
    if (!encoded.ok) return validationError(encoded.message);
    return this.request(method, `${prefix}${encoded.value}${suffix}`, body, options);
  }
  async request(method, path, body, options) {
    if (!options?.omitAuth && !this.apiKey) {
      return validationError(
        "Missing API key. Pass it to `new Nulvey(apiKey)` or set NULVEY_API_KEY.",
        "missing_api_key",
        401
      );
    }
    const reqHeaders = new Headers(this.defaultHeaders);
    if (!reqHeaders.has("accept")) reqHeaders.set("accept", "application/json");
    if (options?.headers) {
      new Headers(options.headers).forEach((value, key) => {
        reqHeaders.set(key, value);
      });
    }
    if (options?.omitAuth) {
      reqHeaders.delete("authorization");
    } else if (this.apiKey) {
      reqHeaders.set("authorization", `Bearer ${this.apiKey}`);
    }
    if (options?.idempotencyKey !== void 0) {
      const cleanKey = String(options.idempotencyKey).trim();
      if (!IDEMPOTENCY_KEY_RE.test(cleanKey)) {
        return validationError(
          "Invalid idempotencyKey: must be 1-256 printable ASCII characters without whitespace."
        );
      }
      reqHeaders.set("idempotency-key", cleanKey);
    }
    const hasBody = body !== void 0 && method !== "GET" && method !== "HEAD";
    let serializedBody;
    if (hasBody) {
      try {
        serializedBody = JSON.stringify(body);
      } catch (err) {
        return validationError(
          `Failed to serialize request body: ${err instanceof Error ? err.message : "invalid JSON"}`,
          "serialization_error"
        );
      }
      reqHeaders.set("content-type", "application/json");
    }
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this.timeoutMs);
    const externalSignal = options?.signal;
    const onExternalAbort = () => controller.abort(externalSignal?.reason);
    if (externalSignal) {
      if (externalSignal.aborted) {
        clearTimeout(timer);
        return {
          data: null,
          error: { statusCode: 0, name: "aborted_error", message: "Request was aborted." },
          headers: {}
        };
      }
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
    try {
      const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers: reqHeaders,
        body: serializedBody,
        redirect: "manual",
        signal: controller.signal
      });
      const respHeaders = headersToRecord(res.headers);
      if (res.status >= 300 && res.status < 400) {
        return {
          data: null,
          error: {
            statusCode: res.status,
            name: "redirect_blocked",
            message: `Unexpected redirect HTTP ${res.status}. Refusing to forward credentials across redirects.`
          },
          headers: respHeaders
        };
      }
      const rawText = await res.text();
      let parsed = null;
      if (rawText) {
        try {
          parsed = JSON.parse(rawText);
        } catch {
          parsed = { message: redactSecrets(rawText.slice(0, 400)) };
        }
      }
      if (!res.ok) {
        const obj = parsed && typeof parsed === "object" ? parsed : {};
        return {
          data: null,
          error: {
            statusCode: res.status,
            name: String(obj.name || obj.error || `http_${res.status}`),
            message: redactSecrets(String(obj.message || obj.error || res.statusText || "Request failed"))
          },
          headers: respHeaders
        };
      }
      return {
        data: parsed,
        error: null,
        headers: respHeaders
      };
    } catch (err) {
      const isAbort = err instanceof Error && err.name === "AbortError";
      return {
        data: null,
        error: {
          statusCode: 0,
          name: timedOut ? "timeout_error" : isAbort ? "aborted_error" : "network_error",
          message: redactSecrets(
            timedOut ? `Request timed out after ${this.timeoutMs} ms` : isAbort ? "Request was aborted." : err instanceof Error ? err.message : "Network request failed"
          )
        },
        headers: {}
      };
    } finally {
      clearTimeout(timer);
      if (externalSignal) {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
    }
  }
};
var index_default = Nulvey;
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  DEFAULT_BASE_URL,
  Nulvey,
  verifyWebhookSignature
});
