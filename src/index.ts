/**
 * Official zero-dependency TypeScript/JavaScript SDK for Nulvey.
 *
 * Works in Node.js 18+, Cloudflare Workers, Deno, Bun, and Edge runtimes
 * using native `fetch` and Web Crypto (`crypto.subtle`).
 */

export const DEFAULT_BASE_URL = 'https://nulvey-api.nexatools.in';
const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_BATCH_SIZE = 100;
const IDEMPOTENCY_KEY_RE = /^[\x21-\x7E]{1,256}$/;
const API_KEY_REDACTION_RE = /\b(nv|re|zk|nx|priv)_(?:(?:live|test)_)?[A-Za-z0-9_-]{8,}\b/gi;
const WHSEC_REDACTION_RE = /\bwhsec_[A-Za-z0-9_-]+\b/gi;
const BEARER_REDACTION_RE = /Bearer\s+[A-Za-z0-9._~+/=-]+/gi;

export interface NulveyOptions {
  /** Override API origin (HTTPS required outside localhost/127.0.0.1/[::1]; no embedded credentials). */
  baseUrl?: string;
  /** Custom fetch implementation (useful for testing or custom dispatchers). */
  fetch?: typeof globalThis.fetch;
  /** Per-request timeout in milliseconds (positive finite number, default: 15000). */
  timeoutMs?: number;
  /** Additional headers sent on every request. */
  headers?: HeadersInit;
}

export interface NulveyErrorResponse {
  statusCode: number;
  name: string;
  message: string;
}

export interface NulveyResult<T> {
  data: T | null;
  error: NulveyErrorResponse | null;
  headers: Record<string, string>;
}

export interface RequestOptions {
  /** Stable idempotency key (1-256 printable ASCII chars) reused across retries of the same intent. */
  idempotencyKey?: string;
  headers?: HeadersInit;
  signal?: AbortSignal;
}

export interface PaginationParams {
  limit?: number;
  cursor?: string;
  after?: string;
  before?: string;
}

export interface PaginatedResponse<T> {
  object?: string;
  data: T[];
  has_more?: boolean;
  next_cursor?: string | null;
}

export interface EmailTag {
  name: string;
  value: string;
}

export interface EmailAttachment {
  filename: string;
  content?: string;
  path?: string;
  content_type?: string;
  contentType?: string;
  content_id?: string;
}

export interface SendEmailPayload {
  from: string;
  to: string | string[];
  subject: string;
  html?: string;
  text?: string;
  cc?: string | string[];
  bcc?: string | string[];
  reply_to?: string | string[];
  replyTo?: string | string[];
  headers?: Record<string, string>;
  tags?: EmailTag[];
  attachments?: EmailAttachment[];
  scheduled_at?: string;
  scheduledAt?: string;
  execution_guard?: {
    dry_run?: boolean;
  };
  [key: string]: unknown;
}

export interface SendEmailResponse {
  id: string;
  created_at?: string;
  ephemeral_vaults?: Array<Record<string, unknown>>;
  insights?: Record<string, unknown>;
  quota_state?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface SendBatchResponse {
  data: Array<{ id?: string; error?: Record<string, unknown>; [key: string]: unknown }>;
  [key: string]: unknown;
}

export interface EmailRecord {
  id: string;
  object?: string;
  from?: string;
  to?: string[];
  subject?: string;
  status?: string;
  created_at?: string;
  scheduled_at?: string | null;
  [key: string]: unknown;
}

export interface AnalyzeEmailPayload {
  from?: string;
  to?: string | string[];
  subject?: string;
  html?: string;
  text?: string;
  [key: string]: unknown;
}

export interface MetricsQueryParams {
  days?: number;
  domain?: string;
  groupBy?: 'day' | 'domain';
}

export interface DomainCreatePayload {
  name: string;
  region?: string;
  privacy_retention_mode?: string;
  tls?: 'enforced' | 'opportunistic';
  [key: string]: unknown;
}

export interface DomainUpdatePayload {
  privacy_retention_mode?: string;
  tls?: 'enforced' | 'opportunistic';
  open_tracking?: boolean;
  click_tracking?: boolean;
  [key: string]: unknown;
}

export interface DomainRecord {
  id: string;
  name?: string;
  domain_name?: string;
  status?: string;
  records?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface ApiKeyCreatePayload {
  name: string;
  permission?: 'full_access' | 'sending_access' | 'templates_read';
  scopes?: string[];
  domain_id?: string;
  domain_scope?: string;
  prefix?: 'nv' | 'zk' | 'priv' | 're' | 'nx';
  environment?: 'live' | 'test';
}

export interface ApiKeyRecord {
  id: string;
  name: string;
  key_prefix?: string;
  token?: string;
  mode?: 'live' | 'test';
  permission?: string;
  scopes?: string[];
  domain_scope?: string;
  created_at?: string;
  [key: string]: unknown;
}

export interface WebhookCreatePayload {
  endpoint: string;
  events: string[];
  [key: string]: unknown;
}

export interface WebhookUpdatePayload {
  endpoint?: string;
  events?: string[];
  status?: 'enabled' | 'disabled';
  [key: string]: unknown;
}

export interface WebhookRecord {
  id: string;
  endpoint?: string;
  events?: string[];
  status?: string;
  signing_secret?: string;
  created_at?: string;
  [key: string]: unknown;
}

export interface AudienceCreatePayload {
  name: string;
}

export interface AudienceRecord {
  id: string;
  name: string;
  created_at?: string;
  [key: string]: unknown;
}

export interface ContactPayload {
  email: string;
  first_name?: string;
  last_name?: string;
  unsubscribed?: boolean;
  [key: string]: unknown;
}

export interface ContactRecord {
  id: string;
  email: string;
  first_name?: string;
  last_name?: string;
  unsubscribed?: boolean;
  created_at?: string;
  [key: string]: unknown;
}

export interface BroadcastCreatePayload {
  audience_id: string;
  from: string;
  subject: string;
  html?: string;
  text?: string;
  name?: string;
  reply_to?: string | string[];
  [key: string]: unknown;
}

export interface BroadcastRecord {
  id: string;
  name?: string;
  subject?: string;
  status?: string;
  audience_id?: string;
  created_at?: string;
  [key: string]: unknown;
}

export interface SuppressionCreatePayload {
  email: string;
  reason?: string;
}

export interface SuppressionRecord {
  email: string;
  reason?: string;
  created_at?: string;
  [key: string]: unknown;
}

export interface VaultPeekResponse {
  object?: string;
  vault_id?: string;
  active?: boolean;
  ttl?: number;
  expires_at?: string;
  remaining_seconds?: number;
  requires_passphrase?: boolean;
  passphrase_hint?: string | null;
  bot_safe_peek?: boolean;
  error?: string;
  message?: string;
  [key: string]: unknown;
}

export interface VaultRevealResponse {
  ciphertext?: string;
  iv?: string;
  auth_tag?: string;
  requires_passphrase?: boolean;
  passphrase_salt?: string | null;
  passphrase_hint?: string | null;
  [key: string]: unknown;
}

export interface TemplateRenderOptions {
  from?: string;
  format?: 'all' | 'html' | 'text';
}

export interface VerifyWebhookSignatureParams {
  /** Raw unparsed UTF-8 request body string or raw bytes (`Uint8Array` / `Buffer`). */
  payload: string | Uint8Array;
  /** Value of the `Nulvey-Signature` header (`t=<unix>,v1=<hex>`). Supports multiple `v1=` signatures during rotation. */
  header: string;
  /** Your webhook endpoint's signing secret (`whsec_...`). */
  secret: string;
  /** Maximum allowed clock skew in seconds (non-negative finite number, default: 300). */
  toleranceSeconds?: number;
  /** Optional override for current Unix epoch seconds (for testing). */
  nowSeconds?: number;
}

function redactSecrets(input: string): string {
  return String(input || '')
    .replace(BEARER_REDACTION_RE, 'Bearer [REDACTED]')
    .replace(WHSEC_REDACTION_RE, 'whsec_[REDACTED]')
    .replace(API_KEY_REDACTION_RE, '$1_[REDACTED]');
}

function validationError<T>(message: string, name = 'validation_error', statusCode = 400): NulveyResult<T> {
  return {
    data: null,
    error: { statusCode, name, message: redactSecrets(message) },
    headers: {},
  };
}

function resolveBaseUrl(raw?: string): string {
  const candidate = (raw || DEFAULT_BASE_URL).trim().replace(/\/+$/, '');
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error(`Invalid Nulvey baseUrl: "${redactSecrets(candidate)}"`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Nulvey baseUrl must not contain embedded credentials.');
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLocal)) {
    throw new Error('Nulvey baseUrl must use HTTPS (HTTP is only allowed for localhost/127.0.0.1).');
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, '');
}

function encodeSegmentSafe(
  value: string,
  label: string
): { ok: true; value: string } | { ok: false; message: string } {
  const clean = String(value ?? '').trim();
  if (
    !clean ||
    clean.length > 256 ||
    clean === '.' ||
    clean === '..' ||
    clean.includes('/') ||
    clean.includes('\\') ||
    clean.includes('..') ||
    clean.includes('?') ||
    clean.includes('#') ||
    /[\x00-\x1f\x7f]/.test(clean)
  ) {
    return { ok: false, message: `Invalid ${label}: contains disallowed path characters.` };
  }
  return { ok: true, value: encodeURIComponent(clean) };
}

function buildQuery(params?: Record<string, string | number | boolean | undefined | null>): string {
  if (!params) return '';
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && String(v) !== '') {
      sp.set(k, String(v));
    }
  }
  const qs = sp.toString();
  return qs ? `?${qs}` : '';
}

function readEnvApiKey(): string {
  try {
    const p = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
    return String(p?.env?.NULVEY_API_KEY || '').trim();
  } catch {
    return '';
  }
}

function toHex(bytes: ArrayBuffer): string {
  const arr = new Uint8Array(bytes);
  let out = '';
  for (let i = 0; i < arr.length; i += 1) {
    out += arr[i].toString(16).padStart(2, '0');
  }
  return out;
}

function constantTimeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length || a.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function headersToRecord(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

/**
 * Verifies a `Nulvey-Signature` header (`t=<unix>,v1=<hex>`) over the raw request body
 * using Web Crypto HMAC-SHA256 and constant-time comparison.
 * Supports multiple `v1=` signatures for zero-downtime secret rotation.
 */
export async function verifyWebhookSignature(
  params: VerifyWebhookSignatureParams
): Promise<boolean> {
  const header = String(params.header || '').trim();
  const secret = String(params.secret || '').trim();
  const tolerance = params.toleranceSeconds ?? 300;
  if (!header || !secret || !Number.isFinite(tolerance) || tolerance < 0) return false;

  let timestampStr = '';
  let timestampCount = 0;
  const signatures: string[] = [];
  for (const part of header.split(',')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key === 't') {
      timestampCount += 1;
      if (!timestampStr) timestampStr = val;
    } else if (key === 'v1' && val) {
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

  const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(nowSec) || Math.abs(nowSec - ts) > tolerance) {
    return false;
  }

  const enc = new TextEncoder();
  const prefixBytes = enc.encode(`${ts}.`);
  const payloadBytes =
    params.payload instanceof Uint8Array
      ? params.payload
      : enc.encode(String(params.payload ?? ''));
  const message = new Uint8Array(prefixBytes.length + payloadBytes.length);
  message.set(prefixBytes, 0);
  message.set(payloadBytes, prefixBytes.length);

  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const mac = await globalThis.crypto.subtle.sign('HMAC', cryptoKey, message);
  const expectedHex = toHex(mac);

  let matched = 0;
  for (const candidate of validSigs) {
    matched |= constantTimeEqualHex(expectedHex, candidate) ? 1 : 0;
  }
  return matched === 1;
}

export class Nulvey {
  private readonly apiKey: string;
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly timeoutMs: number;
  private readonly defaultHeaders: HeadersInit | undefined;

  public readonly emails: {
    send: (payload: SendEmailPayload, options?: RequestOptions) => Promise<NulveyResult<SendEmailResponse>>;
    list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<EmailRecord>>>;
    get: (id: string) => Promise<NulveyResult<EmailRecord>>;
    update: (id: string, payload: { scheduled_at?: string | null; scheduledAt?: string | null }) => Promise<NulveyResult<EmailRecord>>;
    cancel: (id: string) => Promise<NulveyResult<EmailRecord>>;
    analyze: (payload: AnalyzeEmailPayload) => Promise<NulveyResult<Record<string, unknown>>>;
    metrics: (params?: MetricsQueryParams) => Promise<NulveyResult<Record<string, unknown>>>;
  };

  public readonly batch: {
    send: (
      emails: SendEmailPayload[],
      options?: RequestOptions
    ) => Promise<NulveyResult<SendBatchResponse>>;
  };

  public readonly domains: {
    list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<DomainRecord>>>;
    create: (payload: DomainCreatePayload) => Promise<NulveyResult<DomainRecord>>;
    get: (id: string) => Promise<NulveyResult<DomainRecord>>;
    update: (id: string, payload: DomainUpdatePayload) => Promise<NulveyResult<DomainRecord>>;
    verify: (id: string) => Promise<NulveyResult<DomainRecord>>;
    recommendations: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
    forceRefreshDns: (id: string) => Promise<NulveyResult<DomainRecord>>;
    remove: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
  };

  public readonly apiKeys: {
    list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<ApiKeyRecord>>>;
    create: (payload: ApiKeyCreatePayload) => Promise<NulveyResult<ApiKeyRecord>>;
    rename: (id: string, name: string) => Promise<NulveyResult<ApiKeyRecord>>;
    update: (id: string, payload: { name: string }) => Promise<NulveyResult<ApiKeyRecord>>;
    rotate: (id: string) => Promise<NulveyResult<ApiKeyRecord>>;
    remove: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
  };

  public readonly webhooks: {
    list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<WebhookRecord>>>;
    create: (payload: WebhookCreatePayload) => Promise<NulveyResult<WebhookRecord>>;
    get: (id: string) => Promise<NulveyResult<WebhookRecord>>;
    update: (id: string, payload: WebhookUpdatePayload) => Promise<NulveyResult<WebhookRecord>>;
    remove: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
    test: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
    deliveries: (id: string, params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<Record<string, unknown>>>>;
    replay: (id: string, deliveryId: string) => Promise<NulveyResult<Record<string, unknown>>>;
    verifySignature: typeof verifyWebhookSignature;
  };

  public readonly audiences: {
    list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<AudienceRecord>>>;
    create: (payload: AudienceCreatePayload) => Promise<NulveyResult<AudienceRecord>>;
    get: (id: string) => Promise<NulveyResult<AudienceRecord>>;
    remove: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
  };

  public readonly segments: {
    list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<AudienceRecord>>>;
    create: (payload: AudienceCreatePayload) => Promise<NulveyResult<AudienceRecord>>;
    get: (id: string) => Promise<NulveyResult<AudienceRecord>>;
    remove: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
  };

  public readonly contacts: {
    list: (audienceId: string, params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<ContactRecord>>>;
    create: (audienceId: string, payload: ContactPayload) => Promise<NulveyResult<ContactRecord>>;
    get: (audienceId: string, idOrEmail: string) => Promise<NulveyResult<ContactRecord>>;
    update: (audienceId: string, idOrEmail: string, payload: Partial<ContactPayload>) => Promise<NulveyResult<ContactRecord>>;
    remove: (audienceId: string, idOrEmail: string) => Promise<NulveyResult<Record<string, unknown>>>;
  };

  public readonly broadcasts: {
    list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<BroadcastRecord>>>;
    create: (payload: BroadcastCreatePayload) => Promise<NulveyResult<BroadcastRecord>>;
    get: (id: string) => Promise<NulveyResult<BroadcastRecord>>;
    update: (id: string, payload: Partial<BroadcastCreatePayload>) => Promise<NulveyResult<BroadcastRecord>>;
    send: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
    remove: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
  };

  public readonly suppressions: {
    list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<SuppressionRecord>>>;
    create: (payload: SuppressionCreatePayload) => Promise<NulveyResult<SuppressionRecord>>;
    remove: (email: string) => Promise<NulveyResult<Record<string, unknown>>>;
  };

  public readonly templates: {
    list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<Record<string, unknown>>>>;
    get: (slug: string) => Promise<NulveyResult<Record<string, unknown>>>;
    render: (
      slug: string,
      variables: Record<string, unknown>,
      options?: TemplateRenderOptions
    ) => Promise<NulveyResult<Record<string, unknown>>>;
  };

  public readonly logs: {
    list: (params?: PaginationParams & Record<string, string | number | boolean | undefined>) => Promise<NulveyResult<PaginatedResponse<Record<string, unknown>>>>;
    purge: () => Promise<NulveyResult<Record<string, unknown>>>;
  };

  public readonly vault: {
    peek: (vaultId: string) => Promise<NulveyResult<VaultPeekResponse>>;
    reveal: (vaultId: string) => Promise<NulveyResult<VaultRevealResponse>>;
    revoke: (vaultId: string) => Promise<NulveyResult<Record<string, unknown>>>;
  };

  constructor(apiKey?: string, options: NulveyOptions = {}) {
    this.apiKey = (apiKey ?? readEnvApiKey()).trim();
    this.baseUrl = resolveBaseUrl(options.baseUrl);
    const f = options.fetch ?? globalThis.fetch;
    if (typeof f !== 'function') {
      throw new Error('Global fetch is unavailable. Pass options.fetch or use Node.js 18+.');
    }
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > 2_147_483_647) {
      throw new Error('Nulvey timeoutMs must be a positive finite number up to 2147483647.');
    }
    this.fetchImpl = f;
    this.timeoutMs = timeoutMs;
    this.defaultHeaders = options.headers;

    this.emails = {
      send: (payload, reqOpts) => this.request('POST', '/v1/emails', payload, reqOpts),
      list: (params) => this.request('GET', `/v1/emails${buildQuery(params as Record<string, string | number | undefined>)}`),
      get: (id) => this.requestSeg('GET', '/v1/emails/', id, 'email id'),
      update: (id, payload) => this.requestSeg('PATCH', '/v1/emails/', id, 'email id', '', payload),
      cancel: (id) => this.requestSeg('POST', '/v1/emails/', id, 'email id', '/cancel'),
      analyze: (payload) => this.request('POST', '/v1/emails/analyze', payload),
      metrics: (params) => this.request('GET', `/v1/emails/metrics${buildQuery(params as Record<string, string | number | undefined>)}`),
    };

    this.batch = {
      send: async (emails, reqOpts) => {
        if (!Array.isArray(emails) || emails.length === 0) {
          return validationError('Batch must contain at least 1 email.');
        }
        if (emails.length > MAX_BATCH_SIZE) {
          return validationError(`Batch cannot exceed ${MAX_BATCH_SIZE} emails.`);
        }
        return this.request('POST', '/v1/emails/batch', emails, reqOpts);
      },
    };

    this.domains = {
      list: (params) => this.request('GET', `/v1/domains${buildQuery(params as Record<string, string | number | undefined>)}`),
      create: (payload) => this.request('POST', '/v1/domains', payload),
      get: (id) => this.requestSeg('GET', '/v1/domains/', id, 'domain id'),
      update: (id, payload) => this.requestSeg('PATCH', '/v1/domains/', id, 'domain id', '', payload),
      verify: (id) => this.requestSeg('POST', '/v1/domains/', id, 'domain id', '/verify'),
      recommendations: (id) => this.requestSeg('GET', '/v1/domains/', id, 'domain id', '/recommendations'),
      forceRefreshDns: (id) => this.requestSeg('POST', '/v1/domains/', id, 'domain id', '/force-refresh-dns'),
      remove: (id) => this.requestSeg('DELETE', '/v1/domains/', id, 'domain id'),
    };

    this.apiKeys = {
      list: (params) => this.request('GET', `/v1/api-keys${buildQuery(params as Record<string, string | number | undefined>)}`),
      create: (payload) => this.request('POST', '/v1/api-keys', payload),
      rename: (id, name) => this.requestSeg('PATCH', '/v1/api-keys/', id, 'api key id', '', { name }),
      update: (id, payload) => this.requestSeg('PATCH', '/v1/api-keys/', id, 'api key id', '', { name: payload.name }),
      rotate: (id) => this.requestSeg('POST', '/v1/api-keys/', id, 'api key id', '/rotate'),
      remove: (id) => this.requestSeg('DELETE', '/v1/api-keys/', id, 'api key id'),
    };

    this.webhooks = {
      list: (params) => this.request('GET', `/v1/webhooks${buildQuery(params as Record<string, string | number | undefined>)}`),
      create: (payload) => this.request('POST', '/v1/webhooks', payload),
      get: (id) => this.requestSeg('GET', '/v1/webhooks/', id, 'webhook id'),
      update: (id, payload) => this.requestSeg('PATCH', '/v1/webhooks/', id, 'webhook id', '', payload),
      remove: (id) => this.requestSeg('DELETE', '/v1/webhooks/', id, 'webhook id'),
      test: (id) => this.requestSeg('POST', '/v1/webhooks/', id, 'webhook id', '/test'),
      deliveries: (id, params) =>
        this.requestSeg(
          'GET',
          '/v1/webhooks/',
          id,
          'webhook id',
          `/deliveries${buildQuery(params as Record<string, string | number | undefined>)}`
        ),
      replay: async (id, deliveryId) => {
        const w = encodeSegmentSafe(id, 'webhook id');
        if (!w.ok) return validationError(w.message);
        const d = encodeSegmentSafe(deliveryId, 'delivery id');
        if (!d.ok) return validationError(d.message);
        return this.request('POST', `/v1/webhooks/${w.value}/deliveries/${d.value}/replay`);
      },
      verifySignature: verifyWebhookSignature,
    };

    const collection = {
      list: (params?: PaginationParams) =>
        this.request<PaginatedResponse<AudienceRecord>>(
          'GET',
          `/v1/audiences${buildQuery(params as Record<string, string | number | undefined>)}`
        ),
      create: (payload: AudienceCreatePayload) =>
        this.request<AudienceRecord>('POST', '/v1/audiences', payload),
      get: (id: string) => this.requestSeg<AudienceRecord>('GET', '/v1/audiences/', id, 'audience id'),
      remove: (id: string) => this.requestSeg<Record<string, unknown>>('DELETE', '/v1/audiences/', id, 'audience id'),
    };
    this.audiences = collection;
    this.segments = collection;

    this.contacts = {
      list: (audienceId, params) =>
        this.requestSeg(
          'GET',
          '/v1/audiences/',
          audienceId,
          'audience id',
          `/contacts${buildQuery(params as Record<string, string | number | undefined>)}`
        ),
      create: (audienceId, payload) =>
        this.requestSeg('POST', '/v1/audiences/', audienceId, 'audience id', '/contacts', payload),
      get: async (audienceId, idOrEmail) => {
        const a = encodeSegmentSafe(audienceId, 'audience id');
        if (!a.ok) return validationError(a.message);
        const c = encodeSegmentSafe(idOrEmail, 'contact id or email');
        if (!c.ok) return validationError(c.message);
        return this.request('GET', `/v1/audiences/${a.value}/contacts/${c.value}`);
      },
      update: async (audienceId, idOrEmail, payload) => {
        const a = encodeSegmentSafe(audienceId, 'audience id');
        if (!a.ok) return validationError(a.message);
        const c = encodeSegmentSafe(idOrEmail, 'contact id or email');
        if (!c.ok) return validationError(c.message);
        return this.request('PATCH', `/v1/audiences/${a.value}/contacts/${c.value}`, payload);
      },
      remove: async (audienceId, idOrEmail) => {
        const a = encodeSegmentSafe(audienceId, 'audience id');
        if (!a.ok) return validationError(a.message);
        const c = encodeSegmentSafe(idOrEmail, 'contact id or email');
        if (!c.ok) return validationError(c.message);
        return this.request('DELETE', `/v1/audiences/${a.value}/contacts/${c.value}`);
      },
    };

    this.broadcasts = {
      list: (params) => this.request('GET', `/v1/broadcasts${buildQuery(params as Record<string, string | number | undefined>)}`),
      create: (payload) => this.request('POST', '/v1/broadcasts', payload),
      get: (id) => this.requestSeg('GET', '/v1/broadcasts/', id, 'broadcast id'),
      update: (id, payload) => this.requestSeg('PATCH', '/v1/broadcasts/', id, 'broadcast id', '', payload),
      send: (id) => this.requestSeg('POST', '/v1/broadcasts/', id, 'broadcast id', '/send'),
      remove: (id) => this.requestSeg('DELETE', '/v1/broadcasts/', id, 'broadcast id'),
    };

    this.suppressions = {
      list: (params) => this.request('GET', `/v1/suppressions${buildQuery(params as Record<string, string | number | undefined>)}`),
      create: (payload) => this.request('POST', '/v1/suppressions', payload),
      remove: (email) => this.requestSeg('DELETE', '/v1/suppressions/', email, 'email'),
    };

    this.templates = {
      list: (params) => this.request('GET', `/v1/templates${buildQuery(params as Record<string, string | number | undefined>)}`),
      get: (slug) => this.requestSeg('GET', '/v1/templates/', slug, 'template slug'),
      render: (slug, variables, opts) =>
        this.requestSeg('POST', '/v1/templates/', slug, 'template slug', '/render', {
          variables,
          ...(opts?.from ? { from: opts.from } : {}),
          ...(opts?.format ? { format: opts.format } : {}),
        }),
    };

    this.logs = {
      list: (params) => this.request('GET', `/v1/logs${buildQuery(params as Record<string, string | number | boolean | undefined>)}`),
      purge: () => this.request('DELETE', '/v1/logs/purge'),
    };

    this.vault = {
      peek: (vaultId) =>
        this.requestSeg('GET', '/v1/vault/', vaultId, 'vault id', '?peek=1', undefined, {
          omitAuth: true,
        }),
      reveal: (vaultId) =>
        this.requestSeg('POST', '/v1/vault/', vaultId, 'vault id', '/reveal', undefined, {
          omitAuth: true,
        }),
      revoke: (vaultId) => this.requestSeg('DELETE', '/v1/vault/', vaultId, 'vault id'),
    };
  }

  private async requestSeg<T>(
    method: string,
    prefix: string,
    segment: string,
    label: string,
    suffix = '',
    body?: unknown,
    options?: RequestOptions & { omitAuth?: boolean }
  ): Promise<NulveyResult<T>> {
    const encoded = encodeSegmentSafe(segment, label);
    if (!encoded.ok) return validationError(encoded.message);
    return this.request<T>(method, `${prefix}${encoded.value}${suffix}`, body, options);
  }

  private async request<T>(
    method: string,
    path: string,
    body?: unknown,
    options?: RequestOptions & { omitAuth?: boolean }
  ): Promise<NulveyResult<T>> {
    if (!options?.omitAuth && !this.apiKey) {
      return validationError(
        'Missing API key. Pass it to `new Nulvey(apiKey)` or set NULVEY_API_KEY.',
        'missing_api_key',
        401
      );
    }

    const reqHeaders = new Headers(this.defaultHeaders);
    if (!reqHeaders.has('accept')) reqHeaders.set('accept', 'application/json');
    if (options?.headers) {
      new Headers(options.headers).forEach((value, key) => {
        reqHeaders.set(key, value);
      });
    }
    if (options?.omitAuth) {
      reqHeaders.delete('authorization');
    } else if (this.apiKey) {
      reqHeaders.set('authorization', `Bearer ${this.apiKey}`);
    }
    if (options?.idempotencyKey !== undefined) {
      const cleanKey = String(options.idempotencyKey).trim();
      if (!IDEMPOTENCY_KEY_RE.test(cleanKey)) {
        return validationError(
          'Invalid idempotencyKey: must be 1-256 printable ASCII characters without whitespace.'
        );
      }
      reqHeaders.set('idempotency-key', cleanKey);
    }

    const hasBody = body !== undefined && method !== 'GET' && method !== 'HEAD';
    let serializedBody: string | undefined;
    if (hasBody) {
      try {
        serializedBody = JSON.stringify(body);
      } catch (err) {
        return validationError(
          `Failed to serialize request body: ${err instanceof Error ? err.message : 'invalid JSON'}`,
          'serialization_error'
        );
      }
      reqHeaders.set('content-type', 'application/json');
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
          error: { statusCode: 0, name: 'aborted_error', message: 'Request was aborted.' },
          headers: {},
        };
      }
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }

    try {
      const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers: reqHeaders,
        body: serializedBody,
        redirect: 'manual',
        signal: controller.signal,
      });
      const respHeaders = headersToRecord(res.headers);
      if (res.status >= 300 && res.status < 400) {
        return {
          data: null,
          error: {
            statusCode: res.status,
            name: 'redirect_blocked',
            message: `Unexpected redirect HTTP ${res.status}. Refusing to forward credentials across redirects.`,
          },
          headers: respHeaders,
        };
      }

      const rawText = await res.text();
      let parsed: unknown = null;
      if (rawText) {
        try {
          parsed = JSON.parse(rawText);
        } catch {
          parsed = { message: redactSecrets(rawText.slice(0, 400)) };
        }
      }

      if (!res.ok) {
        const obj = (parsed && typeof parsed === 'object' ? parsed : {}) as Record<string, unknown>;
        return {
          data: null,
          error: {
            statusCode: res.status,
            name: String(obj.name || obj.error || `http_${res.status}`),
            message: redactSecrets(String(obj.message || obj.error || res.statusText || 'Request failed')),
          },
          headers: respHeaders,
        };
      }

      return {
        data: parsed as T,
        error: null,
        headers: respHeaders,
      };
    } catch (err) {
      const isAbort = err instanceof Error && err.name === 'AbortError';
      return {
        data: null,
        error: {
          statusCode: 0,
          name: timedOut ? 'timeout_error' : isAbort ? 'aborted_error' : 'network_error',
          message: redactSecrets(
            timedOut
              ? `Request timed out after ${this.timeoutMs} ms`
              : isAbort
              ? 'Request was aborted.'
              : err instanceof Error
              ? err.message
              : 'Network request failed'
          ),
        },
        headers: {},
      };
    } finally {
      clearTimeout(timer);
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    }
  }
}

export default Nulvey;
