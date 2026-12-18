// Format berkas kunci: PEM (PKCS#8), JWK, dan JWK terenkripsi kata sandi.
// Kunci privat yang dimuat diimpor sebagai non-extractable.

import { toBytes, bytesToBase64, base64ToBytes, derToPem, pemToDer } from './encoding.js';
import { importPublicJwk } from './ecdsa.js';

const KEY_ALG = { name: 'ECDSA', namedCurve: 'P-256' };
export const ENCRYPTED_FORMAT = 'sahihsign-encrypted-private-key';
const PBKDF2_ITERATIONS = 600_000; // rekomendasi OWASP untuk PBKDF2-HMAC-SHA256

export class PassphraseRequiredError extends Error {
  constructor() {
    super('Kata sandi diperlukan untuk membuka kunci ini');
    this.name = 'PassphraseRequiredError';
  }
}

export async function privatePem(privateKey) {
  const der = new Uint8Array(await crypto.subtle.exportKey('pkcs8', privateKey));
  return derToPem(der, 'PRIVATE KEY');
}

export async function privateJwk(privateKey) {
  const { kty, crv, x, y, d } = await crypto.subtle.exportKey('jwk', privateKey);
  return { kty, crv, x, y, d };
}

async function deriveWrapKey(passphrase, salt, iterations, usage) {
  const base = await crypto.subtle.importKey('raw', toBytes(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    [usage],
  );
}

/** Membungkus PKCS#8 dengan AES-256-GCM; kunci pembungkus diturunkan dari kata sandi via PBKDF2. */
export async function encryptPrivateKey(privateKey, passphrase, iterations = PBKDF2_ITERATIONS) {
  if (passphrase.length < 8) throw new Error('Kata sandi minimal 8 karakter');
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrapKey = await deriveWrapKey(passphrase, salt, iterations, 'encrypt');
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', privateKey));
  const data = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrapKey, pkcs8));
  pkcs8.fill(0);
  const { x, y } = await crypto.subtle.exportKey('jwk', privateKey);
  return {
    format: ENCRYPTED_FORMAT,
    version: 1,
    kdf: { name: 'PBKDF2-SHA256', iterations, salt: bytesToBase64(salt) },
    cipher: { name: 'AES-256-GCM', iv: bytesToBase64(iv) },
    data: bytesToBase64(data),
    publicKeyJwk: { kty: 'EC', crv: 'P-256', x, y },
  };
}

export function isEncryptedKeyText(text) {
  try {
    return JSON.parse(text).format === ENCRYPTED_FORMAT;
  } catch {
    return false;
  }
}

async function decryptPkcs8(file, passphrase) {
  const wrapKey = await deriveWrapKey(passphrase, base64ToBytes(file.kdf.salt), file.kdf.iterations, 'decrypt');
  try {
    return new Uint8Array(await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: base64ToBytes(file.cipher.iv) },
      wrapKey,
      base64ToBytes(file.data),
    ));
  } catch {
    throw new Error('Kata sandi salah, atau berkas kunci rusak');
  }
}

async function fromPkcs8(der) {
  const extractable = await crypto.subtle.importKey('pkcs8', der, KEY_ALG, true, ['sign']);
  return fromJwk(await crypto.subtle.exportKey('jwk', extractable));
}

async function fromJwk({ x, y, d }) {
  const publicPart = { kty: 'EC', crv: 'P-256', x, y };
  return {
    privateKey: await crypto.subtle.importKey('jwk', { ...publicPart, d }, KEY_ALG, false, ['sign']),
    publicKey: await crypto.subtle.importKey('jwk', publicPart, KEY_ALG, true, ['verify']),
  };
}

/** Membaca kunci privat dari teks PEM, JWK, atau JWK terenkripsi. */
export async function readPrivateKey(text, passphrase = '') {
  const src = String(text).trim();
  if (src.startsWith('-----BEGIN')) return fromPkcs8(pemToDer(src, 'PRIVATE KEY'));
  const obj = JSON.parse(src);
  if (obj.format === ENCRYPTED_FORMAT) {
    if (!passphrase) throw new PassphraseRequiredError();
    return fromPkcs8(await decryptPkcs8(obj, passphrase));
  }
  if (obj.kty !== 'EC' || obj.crv !== 'P-256' || !obj.d) throw new Error('Berkas bukan kunci privat P-256');
  return fromJwk(obj);
}

/** Membaca kunci publik dari PEM (SPKI), JWK, atau entri direktori. */
export async function readPublicKey(text) {
  const src = String(text).trim();
  if (src.startsWith('-----BEGIN')) {
    return crypto.subtle.importKey('spki', pemToDer(src, 'PUBLIC KEY'), KEY_ALG, true, ['verify']);
  }
  const obj = JSON.parse(src);
  const jwk = obj.publicKeyJwk ?? obj;
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || 'd' in jwk) throw new Error('Berkas bukan kunci publik P-256');
  return importPublicJwk(jwk);
}
