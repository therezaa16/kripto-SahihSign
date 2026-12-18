// Berkas tanda tangan terpisah: JSON (format utama) dan DER (.sig, kompatibel OpenSSL).

import { toBytes, bytesToHex, bytesToBase64 } from './encoding.js';

export const SIGNATURE_FORMAT = 'sahihsign-ecdsa-p256-sha256-v1';

/** r || s (64 byte) menjadi SEQUENCE { INTEGER r, INTEGER s } DER. */
export function toDer(raw) {
  const integer = (bytes) => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    let value = bytes.subarray(start);
    if (value[0] & 0x80) value = Uint8Array.of(0, ...value);
    return Uint8Array.of(0x02, value.length, ...value);
  };
  const r = integer(raw.subarray(0, 32));
  const s = integer(raw.subarray(32));
  return Uint8Array.of(0x30, r.length + s.length, ...r, ...s);
}

export function fromDer(der) {
  let pos = 2;
  const readInteger = () => {
    if (der[pos++] !== 0x02) throw new Error('DER tidak valid');
    const length = der[pos++];
    let value = der.subarray(pos, pos + length);
    pos += length;
    while (value.length > 32 && value[0] === 0) value = value.subarray(1);
    if (value.length > 32) throw new Error('DER tidak valid');
    const out = new Uint8Array(32);
    out.set(value, 32 - value.length);
    return bytesToHex(out);
  };
  if (der[0] !== 0x30) throw new Error('DER tidak valid');
  const r = readInteger();
  const s = readInteger();
  if (pos !== der.length) throw new Error('DER tidak valid');
  return { r, s };
}

export function buildSignatureFile({ document, digestHex, signature, signer, timestamp = new Date().toISOString() }) {
  return {
    format: SIGNATURE_FORMAT,
    algorithm: {
      signature: 'ECDSA',
      curve: 'NIST P-256 (secp256r1)',
      hash: 'SHA-256',
      encoding: 'r || s (IEEE P1363)',
    },
    document: {
      name: document.name,
      size: document.size,
      type: document.type || 'application/octet-stream',
      sha256: digestHex,
    },
    signature: {
      r: signature.r,
      s: signature.s,
      der: bytesToBase64(toDer(signature.raw)),
    },
    signer,
    timestamp,
  };
}

/** Membaca berkas tanda tangan (JSON atau DER). Mengembalikan { r, s, meta }. */
export function parseSignatureFile(input) {
  const bytes = toBytes(input);
  if (bytes[0] === 0x30) return { ...fromDer(bytes), meta: null };
  let obj;
  try {
    obj = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new Error('Berkas tanda tangan tidak dikenali');
  }
  const hex64 = /^[0-9a-f]{64}$/;
  if (obj.format !== SIGNATURE_FORMAT || !hex64.test(obj.signature?.r ?? '') || !hex64.test(obj.signature?.s ?? '')) {
    throw new Error('Berkas tanda tangan tidak valid');
  }
  return { r: obj.signature.r, s: obj.signature.s, meta: obj };
}
