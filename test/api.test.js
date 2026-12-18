import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createApp } from '../src/server/app.js';
import { generateKeyPair, publicJwk, fingerprint } from '../src/web/js/crypto/ecdsa.js';
import { proofMessage } from '../src/web/js/core/proof.js';
import { bytesToBase64 } from '../src/web/js/crypto/encoding.js';

let dir;
let server;
let base;

before(async () => {
  dir = await mkdtemp(join(tmpdir(), 'sahihsign-'));
  const app = createApp({ dataFile: join(dir, 'keys.json'), rateLimit: { max: 100, windowMs: 60_000 } });
  await app.store.load();
  server = app.server;
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
  await rm(dir, { recursive: true, force: true });
});

async function makeBody(name = 'Eliza') {
  const pair = await generateKeyPair();
  const jwk = await publicJwk(pair.publicKey);
  const fp = await fingerprint(pair.publicKey);
  const timestamp = new Date().toISOString();
  const msg = new TextEncoder().encode(proofMessage({ name, email: '', fingerprint: fp, timestamp }));
  const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, msg));
  return { name, email: '', timestamp, publicKey: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, signature: bytesToBase64(raw) };
}

const post = (body) => fetch(`${base}/api/keys`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: typeof body === 'string' ? body : JSON.stringify(body),
});

test('GET /api/health melaporkan status', async () => {
  const res = await fetch(`${base}/api/health`);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).ok, true);
});

test('POST kunci dengan bukti valid menghasilkan 201, lalu duplikat ditolak 409', async () => {
  const body = await makeBody();
  const first = await post(body);
  assert.equal(first.status, 201);
  const created = (await first.json()).key;
  assert.match(created.fingerprint, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);

  const again = await post(body);
  assert.equal(again.status, 409);
});

test('bukti kepemilikan yang rusak ditolak 422', async () => {
  const body = await makeBody('Budi');
  body.name = 'Mallory';
  const res = await post(body);
  assert.equal(res.status, 422);
});

test('JSON rusak ditolak 400', async () => {
  const res = await post('{ rusak');
  assert.equal(res.status, 400);
});

test('Content-Type selain JSON ditolak 415', async () => {
  const res = await fetch(`${base}/api/keys`, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: '{}' });
  assert.equal(res.status, 415);
});

test('GET /api/keys mengembalikan daftar yang sudah terbit', async () => {
  const res = await fetch(`${base}/api/keys`);
  const { keys } = await res.json();
  assert.ok(keys.length >= 1);
  assert.equal(keys[0].d, undefined);
});

test('batas laju berlaku untuk POST (instans terpisah dengan batas 3)', async () => {
  const limited = createApp({ dataFile: join(dir, 'limited.json'), rateLimit: { max: 3, windowMs: 60_000 } });
  await new Promise((resolve) => limited.server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${limited.server.address().port}/api/keys`;
  const statuses = [];
  try {
    for (let i = 0; i < 4; i++) {
      const res = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      statuses.push(res.status);
    }
  } finally {
    await new Promise((resolve) => limited.server.close(resolve));
  }
  assert.deepEqual(statuses.slice(0, 3), [422, 422, 422]);
  assert.equal(statuses[3], 429);
});

test('halaman utama disajikan dengan header keamanan', async () => {
  const res = await fetch(`${base}/`);
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.match(await res.text(), /SahihSign/);
});

test('path traversal tidak bisa keluar dari folder web', async () => {
  const res = await fetch(`${base}/..%2F..%2Fpackage.json`);
  assert.notEqual(res.status, 200);
});

test('rute API yang tidak ada mengembalikan 404 dalam JSON', async () => {
  const res = await fetch(`${base}/api/tidak-ada`);
  assert.equal(res.status, 404);
  assert.ok((await res.json()).error);
});
