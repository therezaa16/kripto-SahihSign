// ECDSA P-256 dengan SHA-256 melalui Web Crypto API.
// Nonce k dibangkitkan oleh CSPRNG di dalam pustaka dan tidak pernah terlihat oleh JavaScript.

import { toBytes, bytesToHex, hexToBytes, base64UrlToBytes, derToPem } from './encoding.js';

const KEY_ALG = { name: 'ECDSA', namedCurve: 'P-256' };
const SIGN_ALG = { name: 'ECDSA', hash: 'SHA-256' };

export const generateKeyPair = () => crypto.subtle.generateKey(KEY_ALG, true, ['sign', 'verify']);

export async function publicJwk(publicKey) {
  const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', publicKey);
  return { kty, crv, x, y };
}

export async function publicSpkiPem(publicKey) {
  const der = new Uint8Array(await crypto.subtle.exportKey('spki', publicKey));
  return derToPem(der, 'PUBLIC KEY');
}

export function importPublicJwk(jwk) {
  return crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y, ext: true }, KEY_ALG, true, ['verify']);
}

/** Sidik jari = SHA-256 dari SubjectPublicKeyInfo, ditulis berpasangan dengan titik dua. */
export async function fingerprint(publicKey) {
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', publicKey));
  const digest = bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256', spki)));
  return digest.match(/../g).join(':').toUpperCase();
}

/** Koordinat titik publik Q dalam heksadesimal (masing-masing 32 byte). */
export function pointHex(jwk) {
  return {
    x: bytesToHex(base64UrlToBytes(jwk.x)),
    y: bytesToHex(base64UrlToBytes(jwk.y)),
  };
}

/** Penandatanganan: hasilnya r || s (IEEE P1363). */
export async function sign(privateKey, data) {
  const raw = new Uint8Array(await crypto.subtle.sign(SIGN_ALG, privateKey, toBytes(data)));
  return { raw, r: bytesToHex(raw.subarray(0, 32)), s: bytesToHex(raw.subarray(32)) };
}

/** Verifikasi: Web Crypto menghitung ulang SHA-256(data) lalu memeriksa v == r. */
export async function verify(publicKey, data, rHex, sHex) {
  const r = hexToBytes(rHex);
  const s = hexToBytes(sHex);
  if (r.length !== 32 || s.length !== 32) return false;
  const raw = new Uint8Array(64);
  raw.set(r, 0);
  raw.set(s, 32);
  return crypto.subtle.verify(SIGN_ALG, publicKey, raw, toBytes(data));
}
