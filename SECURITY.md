# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `nulvey`, please email **support@nulvey.nexatools.in** with:

- Affected package version (`nulvey@x.y.z`)
- Reproduction steps or proof-of-concept
- Impact assessment

Please do **not** open public GitHub issues for undisclosed vulnerabilities. We aim to acknowledge reports within 48 hours.

## Built-in Security Guarantees

- Enforces HTTPS for all non-localhost `baseUrl` values and rejects embedded URL credentials.
- Refuses to follow `3xx` redirects (`redirect: 'manual'`) so Bearer tokens are never forwarded across origins.
- Strips `Authorization` headers on public vault endpoints (`vault.peek`, `vault.reveal`) even when custom default headers are configured.
- Rejects duplicate timestamps, non-integer timestamps, malformed hex digests, and out-of-window skew in `verifyWebhookSignature` with constant-time HMAC-SHA256 comparison.
- Redacts API keys, webhook signing secrets (`whsec_...`), and Bearer tokens from error responses.
- Validates resource IDs against path traversal and control characters.
