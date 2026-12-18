// SHA-256 (FIPS 180-4) melalui Web Crypto API.

import { toBytes, bytesToHex } from './encoding.js';

export async function sha256(data) {
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', toBytes(data)));
  return { bytes, hex: bytesToHex(bytes) };
}

/** Jumlah bit yang berbeda di antara dua digest heksadesimal. */
export function differingBits(hexA, hexB) {
  let bits = 0;
  for (let i = 0; i < hexA.length; i += 2) {
    let diff = parseInt(hexA.slice(i, i + 2), 16) ^ parseInt(hexB.slice(i, i + 2), 16);
    while (diff) {
      bits += diff & 1;
      diff >>= 1;
    }
  }
  return bits;
}
