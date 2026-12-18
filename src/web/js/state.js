// Keadaan bersama antar tampilan. Kunci privat hanya hidup di memori tab ini.
// Kunci tidak pernah disimpan ke localStorage atau dikirim ke server.

const listeners = new Set();

export const state = {
  keyPair: null,        // { privateKey, publicKey, fingerprint, jwk, name, email }
  lastSignature: null,  // { fileName, digestHex, r, s, json }
};

export function subscribe(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function update(patch) {
  Object.assign(state, patch);
  for (const fn of listeners) fn(state);
}
