import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sha256, differingBits } from '../../src/web/js/crypto/hash.js';
import { generateKeyPair, sign, verify, publicJwk, publicSpkiPem, fingerprint, pointHex } from '../../src/web/js/crypto/ecdsa.js';
import { toDer, fromDer, buildSignatureFile, parseSignatureFile } from '../../src/web/js/crypto/signature-file.js';
import { encryptPrivateKey, readPrivateKey, privatePem, readPublicKey } from '../../src/web/js/crypto/keyfile.js';
import { bytesToHex, hexToBytes, pemToDer } from '../../src/web/js/crypto/encoding.js';
import { traceVerify, modInverse, P256 } from '../../src/web/js/math/ecdsa-trace.js';

const enc = (s) => new TextEncoder().encode(s);

test('SHA-256 cocok dengan vektor uji FIPS 180-4 ("abc")', async () => {
  const { hex } = await sha256('abc');
  assert.equal(hex, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('tanda tangan valid untuk dokumen asli dan gagal jika berubah satu karakter', async () => {
  const { publicKey, privateKey } = await generateKeyPair();
  const doc = enc('Kontrak sewa Rp10.000.000');
  const { r, s } = await sign(privateKey, doc);
  assert.equal(await verify(publicKey, doc, r, s), true);
  assert.equal(await verify(publicKey, enc('Kontrak sewa Rp90.000.000'), r, s), false);
  assert.equal(await verify(publicKey, enc('Kontrak sewa Rp10.000.000 '), r, s), false);
});

test('tanda tangan gagal dengan kunci publik yang berbeda', async () => {
  const alice = await generateKeyPair();
  const bob = await generateKeyPair();
  const doc = enc('dokumen');
  const { r, s } = await sign(alice.privateKey, doc);
  assert.equal(await verify(bob.publicKey, doc, r, s), false);
});

test('efek longsor: satu bit masukan mengubah sekitar separuh bit digest', async () => {
  const a = await sha256('kontrak');
  const b = await sha256('kontrak!');
  const bits = differingBits(a.hex, b.hex);
  assert.ok(bits > 80 && bits < 176, `hanya ${bits} bit berbeda`);
});

test('DER r||s bolak-balik tanpa kehilangan nilai', () => {
  const raw = new Uint8Array(64);
  raw[0] = 0x80; // bit tinggi: harus diberi padding nol
  raw[32] = 0x01;
  const { r, s } = fromDer(toDer(raw));
  assert.equal(r, bytesToHex(raw.subarray(0, 32)));
  assert.equal(s, bytesToHex(raw.subarray(32)));
});

test('berkas tanda tangan JSON dan DER menghasilkan r, s yang sama', async () => {
  const { privateKey, publicKey, jwk } = await generateKeyPair().then(async (p) => ({ ...p, jwk: await publicJwk(p.publicKey) }));
  const doc = enc('isi');
  const signature = await sign(privateKey, doc);
  const json = buildSignatureFile({
    document: { name: 'a.txt', size: 4, type: 'text/plain', sha256: (await sha256(doc)).hex },
    digestHex: (await sha256(doc)).hex,
    signature,
    signer: { name: 'Eliza', fingerprint: await fingerprint(publicKey), publicKey: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y } },
  });
  const fromJson = parseSignatureFile(enc(JSON.stringify(json)));
  const fromDerBytes = parseSignatureFile(toDer(signature.raw));
  assert.equal(fromJson.r, fromDerBytes.r);
  assert.equal(fromJson.s, fromDerBytes.s);
});

test('kunci privat terenkripsi tidak memuat nilai d dan hanya terbuka dengan kata sandi yang benar', async () => {
  const { privateKey, publicKey } = await generateKeyPair();
  const file = await encryptPrivateKey(privateKey, 'rahasia-123', 1000);
  const text = JSON.stringify(file);
  const jwk = await crypto.subtle.exportKey('jwk', privateKey);
  assert.ok(!text.includes(jwk.d), 'nilai d tidak boleh terlihat');

  const opened = await readPrivateKey(text, 'rahasia-123');
  const doc = enc('uji');
  const { r, s } = await sign(opened.privateKey, doc);
  assert.equal(await verify(publicKey, doc, r, s), true);

  await assert.rejects(readPrivateKey(text, 'salah-sandi'), /Kata sandi salah/);
});

test('PEM kunci privat dan publik bisa dibaca ulang', async () => {
  const { privateKey, publicKey } = await generateKeyPair();
  const priv = await readPrivateKey(await privatePem(privateKey));
  const pub = await readPublicKey(await publicSpkiPem(publicKey));
  const doc = enc('pem');
  const { r, s } = await sign(priv.privateKey, doc);
  assert.equal(await verify(pub, doc, r, s), true);
  assert.equal(pemToDer(await publicSpkiPem(publicKey), 'PUBLIC KEY').length > 0, true);
});

test('modInverse dan hex bolak-balik', () => {
  assert.equal((modInverse(3n, 7n) * 3n) % 7n, 1n);
  const hex = 'deadbeef00';
  assert.equal(bytesToHex(hexToBytes(hex)), hex);
});

test('jejak verifikasi langkah demi langkah sepakat dengan Web Crypto', async () => {
  const { privateKey, publicKey } = await generateKeyPair();
  const doc = enc('jejak');
  const { r, s } = await sign(privateKey, doc);
  const { hex } = await sha256(doc);
  const Q = pointHex(await publicJwk(publicKey));

  const good = traceVerify(hex, r, s, Q);
  assert.equal(good.valid, true);
  assert.equal(good.v, r);

  const bad = traceVerify((await sha256('lain')).hex, r, s, Q);
  assert.equal(bad.valid, false);
});

test('titik di luar kurva ditolak oleh jejak verifikasi', () => {
  const bogus = { x: '01', y: '02' };
  const result = traceVerify('00'.repeat(32), '01', '01', bogus);
  assert.equal(result.valid, false);
  assert.ok(P256.n > 0n);
});
