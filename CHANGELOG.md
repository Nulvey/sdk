# Changelog

All notable changes to `nulvey` are documented in this file.

## [1.0.1] - 2026-12-30

### Security
- Reject duplicate `t=` timestamps and non-integer/unsafe timestamps in `verifyWebhookSignature`.
- Delete any default `Authorization` header on public vault endpoints (`vault.peek`, `vault.reveal`) so API keys are never sent unnecessarily.
- Bound `timeoutMs` to `<= 2147483647` to prevent 32-bit `setTimeout` overflow into immediate timeout.

### Changed
- Updated canonical support contact to `support@nulvey.nexatools.in`.

## [1.0.0] - 2026-12-26

### Added
- Initial zero-dependency TypeScript/JavaScript SDK for Node.js 18+, Cloudflare Workers, Bun, and Deno.
- Full coverage for `emails`, `batch`, `domains`, `apiKeys`, `webhooks`, `audiences`, `segments`, `contacts`, `broadcasts`, `suppressions`, `templates`, `logs`, and `vault`.
- Web Crypto `verifyWebhookSignature` with multi-`v1=` rotation support and constant-time comparison.
