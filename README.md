# nulvey

Official zero-dependency TypeScript & Node.js SDK for **Nulvey** — privacy-first transactional and broadcast email API with default zero-body retention and one-time `<secret>` burn vaults.

Works in **Node.js 18+**, **Cloudflare Workers**, **Bun**, **Deno**, and **Next.js** (using native `fetch` and Web Crypto).

## Install

```bash
npm install nulvey
```

## Quick start

```ts
import { Nulvey } from 'nulvey';

const nulvey = new Nulvey(process.env.NULVEY_API_KEY);

const { data, error } = await nulvey.emails.send(
  {
    from: 'Acme <auth@mail.yourdomain.com>',
    to: ['alex@example.com'],
    subject: 'Your one-time setup key',
    html: '<p>Your API token: <secret>tok_live_9821a7f04c9e</secret></p>',
  },
  { idempotencyKey: 'onboarding-user-42' }
);

if (error) {
  console.error(error.statusCode, error.name, error.message);
} else {
  console.log('Sent:', data.id);
}
```

Use an `nv_test_...` API key (or `execution_guard: { dry_run: true }`) during dev/CI to validate requests without sending live emails or consuming quota.

## Resources

- `nulvey.emails` — `send`, `list`, `get`, `update`, `cancel`, `analyze`, `metrics`
- `nulvey.batch` — `send` (up to 100 emails)
- `nulvey.domains` — `list`, `create`, `get`, `update`, `verify`, `recommendations`, `forceRefreshDns`, `remove`
- `nulvey.apiKeys` — `list`, `create`, `rename`, `update`, `rotate`, `remove`
- `nulvey.webhooks` — `list`, `create`, `get`, `update`, `remove`, `test`, `deliveries`, `replay`, `verifySignature`
- `nulvey.audiences` / `nulvey.segments` — `list`, `create`, `get`, `remove`
- `nulvey.contacts` — `list`, `create`, `get`, `update`, `remove`
- `nulvey.broadcasts` — `list`, `create`, `get`, `update`, `send`, `remove`
- `nulvey.suppressions` — `list`, `create`, `remove`
- `nulvey.templates` — `list`, `get`, `render` (paid recurring plans)
- `nulvey.logs` — `list`, `purge`
- `nulvey.vault` — `peek`, `reveal`, `revoke`

## Verify webhook signatures

```ts
import { verifyWebhookSignature } from 'nulvey';

const isValid = await verifyWebhookSignature({
  payload: rawBody, // string or raw Uint8Array / Buffer
  header: request.headers.get('nulvey-signature') ?? '',
  secret: process.env.NULVEY_WEBHOOK_SECRET!,
});
```

Supports multiple `v1=` signatures in one header for zero-downtime secret rotation.

## Security

- Enforces HTTPS for all non-localhost `baseUrl` values and rejects embedded credentials.
- Refuses to follow `3xx` redirects so Bearer tokens are never forwarded across origins.
- Validates resource IDs and idempotency keys, returning consistent `{ data, error, headers }` results without unexpected synchronous throws.
- Automatically redacts API keys, webhook secrets (`whsec_...`), and Bearer tokens from error messages.
- Supports CommonJS (`require('nulvey')`) and ESM (`import { Nulvey } from 'nulvey'`) with `.d.mts` / `.d.cts` TypeScript declarations.

## Links

- GitHub: https://github.com/nulvey/sdk
- Website: https://nulvey.nexatools.in
- Documentation: https://nulvey.nexatools.in/docs
- OpenAPI 3.1: https://nulvey-api.nexatools.in/openapi.json
- MCP server: [`@nulvey/mcp`](https://github.com/nulvey/mcp)
- Inbound SMTP daemon: [`nulvey-inbound-smtp`](https://github.com/nulvey/inbound-smtp)
- Support: support@nulvey.nexatools.in

## License

MIT
