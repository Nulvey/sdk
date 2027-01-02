/**
 * Official zero-dependency TypeScript/JavaScript SDK for Nulvey.
 *
 * Works in Node.js 18+, Cloudflare Workers, Deno, Bun, and Edge runtimes
 * using native `fetch` and Web Crypto (`crypto.subtle`).
 */
export declare const DEFAULT_BASE_URL = "https://nulvey-api.nexatools.in";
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
    data: Array<{
        id?: string;
        error?: Record<string, unknown>;
        [key: string]: unknown;
    }>;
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
/**
 * Verifies a `Nulvey-Signature` header (`t=<unix>,v1=<hex>`) over the raw request body
 * using Web Crypto HMAC-SHA256 and constant-time comparison.
 * Supports multiple `v1=` signatures for zero-downtime secret rotation.
 */
export declare function verifyWebhookSignature(params: VerifyWebhookSignatureParams): Promise<boolean>;
export declare class Nulvey {
    private readonly apiKey;
    private readonly baseUrl;
    private readonly fetchImpl;
    private readonly timeoutMs;
    private readonly defaultHeaders;
    readonly emails: {
        send: (payload: SendEmailPayload, options?: RequestOptions) => Promise<NulveyResult<SendEmailResponse>>;
        list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<EmailRecord>>>;
        get: (id: string) => Promise<NulveyResult<EmailRecord>>;
        update: (id: string, payload: {
            scheduled_at?: string | null;
            scheduledAt?: string | null;
        }) => Promise<NulveyResult<EmailRecord>>;
        cancel: (id: string) => Promise<NulveyResult<EmailRecord>>;
        analyze: (payload: AnalyzeEmailPayload) => Promise<NulveyResult<Record<string, unknown>>>;
        metrics: (params?: MetricsQueryParams) => Promise<NulveyResult<Record<string, unknown>>>;
    };
    readonly batch: {
        send: (emails: SendEmailPayload[], options?: RequestOptions) => Promise<NulveyResult<SendBatchResponse>>;
    };
    readonly domains: {
        list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<DomainRecord>>>;
        create: (payload: DomainCreatePayload) => Promise<NulveyResult<DomainRecord>>;
        get: (id: string) => Promise<NulveyResult<DomainRecord>>;
        update: (id: string, payload: DomainUpdatePayload) => Promise<NulveyResult<DomainRecord>>;
        verify: (id: string) => Promise<NulveyResult<DomainRecord>>;
        recommendations: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
        forceRefreshDns: (id: string) => Promise<NulveyResult<DomainRecord>>;
        remove: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
    };
    readonly apiKeys: {
        list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<ApiKeyRecord>>>;
        create: (payload: ApiKeyCreatePayload) => Promise<NulveyResult<ApiKeyRecord>>;
        rename: (id: string, name: string) => Promise<NulveyResult<ApiKeyRecord>>;
        update: (id: string, payload: {
            name: string;
        }) => Promise<NulveyResult<ApiKeyRecord>>;
        rotate: (id: string) => Promise<NulveyResult<ApiKeyRecord>>;
        remove: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
    };
    readonly webhooks: {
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
    readonly audiences: {
        list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<AudienceRecord>>>;
        create: (payload: AudienceCreatePayload) => Promise<NulveyResult<AudienceRecord>>;
        get: (id: string) => Promise<NulveyResult<AudienceRecord>>;
        remove: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
    };
    readonly segments: {
        list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<AudienceRecord>>>;
        create: (payload: AudienceCreatePayload) => Promise<NulveyResult<AudienceRecord>>;
        get: (id: string) => Promise<NulveyResult<AudienceRecord>>;
        remove: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
    };
    readonly contacts: {
        list: (audienceId: string, params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<ContactRecord>>>;
        create: (audienceId: string, payload: ContactPayload) => Promise<NulveyResult<ContactRecord>>;
        get: (audienceId: string, idOrEmail: string) => Promise<NulveyResult<ContactRecord>>;
        update: (audienceId: string, idOrEmail: string, payload: Partial<ContactPayload>) => Promise<NulveyResult<ContactRecord>>;
        remove: (audienceId: string, idOrEmail: string) => Promise<NulveyResult<Record<string, unknown>>>;
    };
    readonly broadcasts: {
        list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<BroadcastRecord>>>;
        create: (payload: BroadcastCreatePayload) => Promise<NulveyResult<BroadcastRecord>>;
        get: (id: string) => Promise<NulveyResult<BroadcastRecord>>;
        update: (id: string, payload: Partial<BroadcastCreatePayload>) => Promise<NulveyResult<BroadcastRecord>>;
        send: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
        remove: (id: string) => Promise<NulveyResult<Record<string, unknown>>>;
    };
    readonly suppressions: {
        list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<SuppressionRecord>>>;
        create: (payload: SuppressionCreatePayload) => Promise<NulveyResult<SuppressionRecord>>;
        remove: (email: string) => Promise<NulveyResult<Record<string, unknown>>>;
    };
    readonly templates: {
        list: (params?: PaginationParams) => Promise<NulveyResult<PaginatedResponse<Record<string, unknown>>>>;
        get: (slug: string) => Promise<NulveyResult<Record<string, unknown>>>;
        render: (slug: string, variables: Record<string, unknown>, options?: TemplateRenderOptions) => Promise<NulveyResult<Record<string, unknown>>>;
    };
    readonly logs: {
        list: (params?: PaginationParams & Record<string, string | number | boolean | undefined>) => Promise<NulveyResult<PaginatedResponse<Record<string, unknown>>>>;
        purge: () => Promise<NulveyResult<Record<string, unknown>>>;
    };
    readonly vault: {
        peek: (vaultId: string) => Promise<NulveyResult<VaultPeekResponse>>;
        reveal: (vaultId: string) => Promise<NulveyResult<VaultRevealResponse>>;
        revoke: (vaultId: string) => Promise<NulveyResult<Record<string, unknown>>>;
    };
    constructor(apiKey?: string, options?: NulveyOptions);
    private requestSeg;
    private request;
}
export default Nulvey;
