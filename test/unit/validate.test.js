import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPair, publicJwk, fingerprint } from '../../src/web/js/crypto/ecdsa.js';
import { proofMessage } from '../../src/web/js/core/proof.js';
import { bytesToBase64 } from '../../src/web/js/crypto/encoding.js';
import { validatePublication, ValidationError, TIMESTAMP_WINDOW_MS } from '../../src/server/validate.js';

async function signedBody({ name = 'Eliza', email = 'eliza@example.com', timestamp = new Date().toISOString(), keys } = {}) {
  const pair = keys ?? await generateKeyPair();
  const jwk = await publicJwk(pair.publicKey);
  const fp = await fingerprint(pair.publicKey);
  const message = new TextEncoder().encode(proofMessage({ name, email, fingerprint: fp, timestamp }));
  const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, message));
  return { body: { name, email, timestamp, publicKey: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, signature: bytesToBase64(raw) }, fp };
}

test('bukti kepemilikan yang benar diterima dan menghasilkan sidik jari yang sama', async () => {
  const { body, fp } = await signedBody();
  const entry = validatePublication(body);
  assert.equal(entry.fingerprint, fp);
  assert.equal(entry.name, 'Eliza');
});

test('bukti yang ditandatangani kunci lain ditolak', async () => {
  const { body } = await signedBody();
  const other = await generateKeyPair();
  const forged = { ...body, publicKey: (await publicJwk(other.publicKey)) };
  assert.throws(() => validatePublication(forged), ValidationError);
});

test('stempel waktu di luar jendela 5 menit ditolak', async () => {
  const old = new Date(Date.now() - TIMESTAMP_WINDOW_MS - 60_000).toISOString();
  const { body } = await signedBody({ timestamp: old });
  assert.throws(() => validatePublication(body), /5 menit/);
});

test('kunci privat yang ikut dikirim ditolak', async () => {
  const { body } = await signedBody();
  assert.throws(() => validatePublication({ ...body, publicKey: { ...body.publicKey, d: 'abc' } }), ValidationError);
});

test('nama kosong ditolak', async () => {
  const { body } = await signedBody();
  assert.throws(() => validatePublication({ ...body, name: '   ' }), /Nama/);
});
