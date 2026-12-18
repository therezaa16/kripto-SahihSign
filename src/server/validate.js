// Validasi permintaan publikasi kunci publik.
// Server memeriksa tiga hal: format kunci, bukti kepemilikan kunci privat, dan jendela waktu.

import { createPublicKey, createHash, verify as cryptoVerify } from 'node:crypto';
import { proofMessage } from '../web/js/core/proof.js';

export const TIMESTAMP_WINDOW_MS = 5 * 60 * 1000;
const NAME_MAX = 80;
const EMAIL_MAX = 120;

export class ValidationError extends Error {}

function fingerprintOf(jwk) {
  const spki = createPublicKey({ key: jwk, format: 'jwk' }).export({ type: 'spki', format: 'der' });
  return createHash('sha256').update(spki).digest('hex').match(/../g).join(':').toUpperCase();
}

export function validatePublication(body, { now = Date.now() } = {}) {
  const name = String(body?.name ?? '').trim();
  const email = String(body?.email ?? '').trim();
  const { publicKey, signature, timestamp } = body ?? {};

  if (!name || name.length > NAME_MAX) throw new ValidationError(`Nama wajib diisi (maks. ${NAME_MAX} karakter)`);
  if (email.length > EMAIL_MAX) throw new ValidationError('Email terlalu panjang');
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new ValidationError('Format email tidak valid');

  const jwk = publicKey;
  if (!jwk || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string' || 'd' in jwk) {
    throw new ValidationError('Kunci publik harus berupa JWK P-256');
  }

  let key;
  try {
    key = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' });
  } catch {
    throw new ValidationError('Titik kunci tidak berada pada kurva P-256');
  }

  const ts = Date.parse(timestamp);
  if (Number.isNaN(ts) || Math.abs(now - ts) > TIMESTAMP_WINDOW_MS) {
    throw new ValidationError('Stempel waktu di luar jendela 5 menit');
  }

  const fingerprint = fingerprintOf({ kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y });
  const message = proofMessage({ name, email, fingerprint, timestamp });
  const sig = Buffer.from(String(signature ?? ''), 'base64');
  if (sig.length !== 64) throw new ValidationError('Bukti kepemilikan tidak valid');

  const ok = cryptoVerify('sha256', Buffer.from(message, 'utf8'), { key, dsaEncoding: 'ieee-p1363' }, sig);
  if (!ok) throw new ValidationError('Bukti kepemilikan kunci privat tidak valid');

  return {
    name,
    email,
    fingerprint,
    publicKey: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y },
    publishedAt: new Date(now).toISOString(),
  };
}
