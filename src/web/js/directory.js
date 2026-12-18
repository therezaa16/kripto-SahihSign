// Klien direktori kunci publik. Kunci privat tidak pernah ikut dikirim.

import { proofMessage } from './core/proof.js';
import { bytesToBase64 } from './crypto/encoding.js';

export async function listEntries() {
  const res = await fetch('/api/keys', { headers: { Accept: 'application/json' } });
  if (!res.ok) throw new Error('Gagal memuat direktori');
  return (await res.json()).keys;
}

/**
 * Menerbitkan kunci publik. Bukti kepemilikan ditandatangani di browser dengan kunci privat,
 * dan diverifikasi ulang oleh server sebelum entri disimpan.
 */
export async function publishKey({ privateKey, publicKey, jwk, fingerprint, name, email }) {
  const timestamp = new Date().toISOString();
  const message = new TextEncoder().encode(proofMessage({ name, email, fingerprint, timestamp }));
  const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, message));
  const body = {
    name,
    email,
    timestamp,
    publicKey: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y },
    signature: bytesToBase64(raw),
  };
  const res = await fetch('/api/keys', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error ?? 'Publikasi gagal');
  return data.key;
}
