import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const esm = await import('../dist/index.mjs');
const require = createRequire(import.meta.url);
const cjs = require('../dist/index.cjs');

test('ESM and CJS bundles export Nulvey and verifyWebhookSignature identically', () => {
  assert.equal(typeof esm.Nulvey, 'function');
  assert.equal(typeof esm.verifyWebhookSignature, 'function');
  assert.equal(typeof cjs.Nulvey, 'function');
  assert.equal(typeof cjs.verifyWebhookSignature, 'function');
  assert.equal(esm.DEFAULT_BASE_URL, 'https://nulvey-api.nexatools.in');
});

test('Constructor rejects insecure HTTP baseUrl, embedded credentials, and bad timeoutMs', () => {
  assert.throws(() => new esm.Nulvey('nv_test_1', { baseUrl: 'http://evil.example.com' }));
  assert.throws(() => new esm.Nulvey('nv_test_1', { baseUrl: 'https://user:pass@nulvey-api.nexatools.in' }));
  assert.throws(() => new esm.Nulvey('nv_test_1', { timeoutMs: 0 }));
  assert.throws(() => new esm.Nulvey('nv_test_1', { timeoutMs: Number.NaN }));
  // Localhost HTTP allowed for development
  assert.doesNotThrow(() => new esm.Nulvey('nv_test_1', { baseUrl: 'http://127.0.0.1:3000' }));
});

test('Consistent { data, error, headers } semantics on path traversal, bad idempotency key, missing key, batch bounds, and serialization errors', async () => {
  let calls = 0;
  const fakeFetch = async () => {
    calls += 1;
    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  };
  const client = new esm.Nulvey('nv_test_secret_token_abcdef', { fetch: fakeFetch });

  for (const badId of ['../admin', 'foo/bar', 'foo?x=1', 'foo#hash', '', '..']) {
    const res = await client.domains.get(badId);
    assert.equal(res.data, null);
    assert.equal(res.error?.statusCode, 400);
    assert.equal(res.error?.name, 'validation_error');
  }

  const badReplay = await client.webhooks.replay('wh_1', '../escape');
  assert.equal(badReplay.error?.name, 'validation_error');

  const badContact = await client.contacts.get('aud_1', 'a/b');
  assert.equal(badContact.error?.name, 'validation_error');

  const badIdem = await client.emails.send(
    { from: 'a@example.com', to: 'b@example.com', subject: 'hi', text: 'hi' },
    { idempotencyKey: 'has whitespace' }
  );
  assert.equal(badIdem.error?.name, 'validation_error');

  const emptyBatch = await client.batch.send([]);
  assert.equal(emptyBatch.error?.name, 'validation_error');

  const hugeBatch = await client.batch.send(
    Array.from({ length: 101 }, () => ({ from: 'a@example.com', to: 'b@example.com', subject: 'x' }))
  );
  assert.equal(hugeBatch.error?.name, 'validation_error');

  const cyclic = {};
  cyclic.self = cyclic;
  const serErr = await client.emails.send(cyclic);
  assert.equal(serErr.error?.name, 'serialization_error');

  // Missing API key fails fast locally for authenticated routes, but allows anonymous vault peek/reveal
  const origEnvKey = process.env.NULVEY_API_KEY;
  delete process.env.NULVEY_API_KEY;
  try {
    const anon = new esm.Nulvey('', { fetch: fakeFetch });
    const unauth = await anon.domains.list();
    assert.equal(unauth.error?.statusCode, 401);
    assert.equal(unauth.error?.name, 'missing_api_key');

    const peek = await anon.vault.peek('vlt_123');
    assert.equal(peek.error, null);
  } finally {
    if (origEnvKey !== undefined) process.env.NULVEY_API_KEY = origEnvKey;
  }

  assert.equal(calls, 1); // Only anonymous vault peek hit fetch!
});

test('Refuses 3xx redirects, normalizes headers case-insensitively, and redacts secrets in error bodies', async () => {
  const redirectClient = new esm.Nulvey('nv_live_sensitive123456', {
    fetch: async (_url, init) => {
      assert.equal(init.redirect, 'manual');
      return new Response('', { status: 302, headers: { location: 'https://attacker.example/' } });
    },
  });
  const redirRes = await redirectClient.domains.list();
  assert.equal(redirRes.data, null);
  assert.equal(redirRes.error?.statusCode, 302);
  assert.equal(redirRes.error?.name, 'redirect_blocked');

  let capturedAuth = '';
  const leakClient = new esm.Nulvey('nv_live_supersecretvalue999', {
    headers: { Authorization: 'Bearer spoofed_lowercase' },
    fetch: async (_url, init) => {
      const h = new Headers(init.headers);
      capturedAuth = h.get('authorization') || '';
      return new Response(
        'Failed with nv_live_supersecretvalue999 and whsec_rotatedkey123 and re_1234567890abcdef and Bearer leaked.tok',
        { status: 500 }
      );
    },
  });
  const errRes = await leakClient.apiKeys.update('key_1', { name: 'New Name' });
  assert.equal(capturedAuth, 'Bearer nv_live_supersecretvalue999');
  assert.equal(errRes.error?.statusCode, 500);
  assert.equal(errRes.error?.message.includes('supersecretvalue999'), false);
  assert.equal(errRes.error?.message.includes('rotatedkey123'), false);
  assert.equal(errRes.error?.message.includes('1234567890abcdef'), false);
  assert.equal(errRes.error?.message.includes('leaked.tok'), false);
});

test('Timeout abort and external AbortSignal cancel cleanly on Node 18+ without AbortSignal.any', async () => {
  const slowClient = new esm.Nulvey('nv_test_timeout', {
    timeoutMs: 30,
    fetch: (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener('abort', () => {
          const e = new Error('aborted');
          e.name = 'AbortError';
          reject(e);
        });
      }),
  });
  const timeoutRes = await slowClient.domains.list();
  assert.equal(timeoutRes.error?.name, 'timeout_error');

  const ac = new AbortController();
  ac.abort();
  const cancelledRes = await slowClient.domains.list();
  assert.ok(cancelledRes.error);
  const preAborted = await slowClient.emails.send(
    { from: 'a@example.com', to: 'b@example.com', subject: 's', text: 't' },
    { signal: ac.signal }
  );
  assert.equal(preAborted.error?.name, 'aborted_error');
});

test('verifyWebhookSignature supports string, raw Uint8Array, multiple v1 rotation sigs, and rejects tampering/expiry', async () => {
  const payload = JSON.stringify({ type: 'email.delivered', id: 'em_abc' });
  const rawBytes = new TextEncoder().encode(payload);
  const oldSecret = 'whsec_old_key';
  const newSecret = 'whsec_new_key';
  const ts = 1_798_000_000;
  const sigOld = crypto.createHmac('sha256', oldSecret).update(`${ts}.${payload}`).digest('hex');
  const sigNew = crypto.createHmac('sha256', newSecret).update(`${ts}.${payload}`).digest('hex');

  assert.equal(
    await esm.verifyWebhookSignature({ payload, header: `t=${ts},v1=${sigNew}`, secret: newSecret, nowSeconds: ts }),
    true
  );
  assert.equal(
    await esm.verifyWebhookSignature({
      payload: rawBytes,
      header: `t=${ts},v1=${sigOld},v1=${sigNew}`,
      secret: newSecret,
      nowSeconds: ts,
    }),
    true
  );
  assert.equal(
    await esm.verifyWebhookSignature({ payload: `${payload} `, header: `t=${ts},v1=${sigNew}`, secret: newSecret, nowSeconds: ts }),
    false
  );
  assert.equal(
    await esm.verifyWebhookSignature({ payload, header: `t=${ts - 301},v1=${sigNew}`, secret: newSecret, nowSeconds: ts }),
    false
  );
  assert.equal(
    await esm.verifyWebhookSignature({ payload, header: `t=${ts + 301},v1=${sigNew}`, secret: newSecret, nowSeconds: ts }),
    false
  );
  assert.equal(
    await esm.verifyWebhookSignature({ payload, header: `t=${ts},v1=deadbeef`, secret: newSecret, nowSeconds: ts }),
    false
  );
  assert.equal(
    await esm.verifyWebhookSignature({ payload, header: `t=${ts},v1=${sigNew}`, secret: '', nowSeconds: ts }),
    false
  );
  // Reject duplicate t= timestamps
  assert.equal(
    await esm.verifyWebhookSignature({
      payload,
      header: `t=${ts},t=${ts + 1},v1=${sigNew}`,
      secret: newSecret,
      nowSeconds: ts,
    }),
    false
  );
});

test('Guards against 32-bit timeout overflow and strips Authorization on public vault endpoints', async () => {
  assert.throws(
    () => new esm.Nulvey('nv_test_key_123456', { timeoutMs: 2_147_483_648 }),
    /2147483647/
  );

  let seenAuth = 'unset';
  const mockFetch = async (_url, init) => {
    const h = new Headers(init?.headers);
    seenAuth = h.get('authorization');
    return new Response(JSON.stringify({ exists: false }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
  const client = new esm.Nulvey('nv_test_secret_leak_check_999', {
    fetch: mockFetch,
    headers: { Authorization: 'Bearer nv_test_default_header_leak_888' },
  });
  await client.vault.peek('vlt_test_1234');
  assert.equal(seenAuth, null);
});

test(
  'Live API check against nulvey-api.nexatools.in returns redacted 401 cleanly',
  { skip: process.env.NULVEY_RUN_LIVE_TESTS !== '1' },
  async () => {
    const client = new esm.Nulvey('nv_test_invalid_live_smoke_987654321');
    const res = await client.domains.list();
    assert.equal(res.data, null);
    assert.equal(res.error?.statusCode, 401);
    assert.equal(res.error?.message.includes('987654321'), false);
  }
);
