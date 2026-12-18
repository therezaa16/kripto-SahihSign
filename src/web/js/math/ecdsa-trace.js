// Verifikasi ECDSA P-256 langkah demi langkah dengan BigInt (edukatif).
// Hanya memakai data publik (e′, r, s, Q). Hasilnya dicocokkan dengan Web Crypto.

const p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;

export const P256 = Object.freeze({
  p,
  a: p - 3n,
  b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
  n: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
  G: {
    x: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
    y: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
  },
});

export const toHex64 = (value) => value.toString(16).padStart(64, '0');

const mod = (x, m = P256.p) => ((x % m) + m) % m;

/** Invers modular dengan algoritma Euclid yang diperluas. */
export function modInverse(a, m) {
  let [r0, r1] = [mod(a, m), m];
  let [s0, s1] = [1n, 0n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  if (r0 !== 1n) throw new Error('Invers modular tidak ada');
  return mod(s0, m);
}

/** Memeriksa y² ≡ x³ + a·x + b (mod p). */
export function isOnCurve(P) {
  if (P === null) return false;
  const { p: prime, a, b } = P256;
  return mod(P.y * P.y - (P.x ** 3n + a * P.x + b), prime) === 0n;
}

/** Penjumlahan titik affine; null berarti titik tak hingga. */
export function add(P, Q) {
  if (P === null) return Q;
  if (Q === null) return P;
  const { p: prime, a } = P256;
  let lambda;
  if (P.x === Q.x) {
    if (mod(P.y + Q.y, prime) === 0n) return null;
    lambda = mod((3n * P.x * P.x + a) * modInverse(2n * P.y, prime), prime);
  } else {
    lambda = mod((Q.y - P.y) * modInverse(Q.x - P.x, prime), prime);
  }
  const x = mod(lambda * lambda - P.x - Q.x, prime);
  return { x, y: mod(lambda * (P.x - x) - P.y, prime) };
}

/** Perkalian skalar k·P (double-and-add). */
export function multiply(k, P) {
  let R = null;
  let A = P;
  for (let e = k; e > 0n; e >>= 1n) {
    if (e & 1n) R = add(R, A);
    A = add(A, A);
  }
  return R;
}

/** u1·G + u2·Q dalam satu lintasan bit (trik Shamir). */
function shamir(u1, u2, Q) {
  const G = P256.G;
  const GQ = add(G, Q);
  let R = null;
  const bits = Math.max(u1.toString(2).length, u2.toString(2).length);
  for (let i = bits - 1; i >= 0; i--) {
    R = add(R, R);
    const b1 = (u1 >> BigInt(i)) & 1n;
    const b2 = (u2 >> BigInt(i)) & 1n;
    if (b1 && b2) R = add(R, GQ);
    else if (b1) R = add(R, G);
    else if (b2) R = add(R, Q);
  }
  return R;
}

/**
 * Menghitung verifikasi ECDSA langkah demi langkah.
 * @param {string} eHex SHA-256 dokumen (64 digit hex)
 * @param {string} rHex komponen r
 * @param {string} sHex komponen s
 * @param {{x: string, y: string}} Qhex kunci publik dalam hex
 * @returns {{valid: boolean, v: string|null, steps: Array<{label: string, value: string, ok?: boolean}>}}
 */
export function traceVerify(eHex, rHex, sHex, Qhex) {
  const { n } = P256;
  const steps = [];
  const e = BigInt(`0x${eHex}`);
  const r = BigInt(`0x${rHex}`);
  const s = BigInt(`0x${sHex}`);
  const Q = { x: BigInt(`0x${Qhex.x}`), y: BigInt(`0x${Qhex.y}`) };

  steps.push({ label: 'e′ = SHA-256(M′)', value: eHex });

  const inRange = r > 0n && r < n && s > 0n && s < n;
  steps.push({ label: '1 ≤ r, s < n', value: inRange ? 'terpenuhi' : 'gagal', ok: inRange });
  const onCurve = isOnCurve(Q);
  steps.push({ label: 'Q berada pada kurva P-256', value: onCurve ? 'ya' : 'tidak', ok: onCurve });
  if (!inRange || !onCurve) return { valid: false, v: null, steps };

  const w = modInverse(s, n);
  const u1 = mod(e * w, n);
  const u2 = mod(r * w, n);
  steps.push(
    { label: 'w = s⁻¹ mod n', value: toHex64(w) },
    { label: 'u₁ = e′·w mod n', value: toHex64(u1) },
    { label: 'u₂ = r·w mod n', value: toHex64(u2) },
  );

  const X = shamir(u1, u2, Q);
  if (X === null) {
    steps.push({ label: 'X = u₁·G + u₂·Q', value: 'titik tak hingga', ok: false });
    return { valid: false, v: null, steps };
  }
  const v = mod(X.x, n);
  steps.push(
    { label: 'X = u₁·G + u₂·Q, ambil x₁', value: toHex64(X.x) },
    { label: 'v = x₁ mod n', value: toHex64(v) },
  );
  const valid = v === r;
  steps.push({ label: 'v = r ?', value: valid ? 'ya → VALID' : 'tidak → TIDAK VALID', ok: valid });
  return { valid, v: toHex64(v), steps };
}
