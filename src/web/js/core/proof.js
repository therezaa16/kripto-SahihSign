// Pesan kanonik untuk bukti kepemilikan kunci privat saat publikasi.
// Dipakai oleh browser (pembuat bukti) dan server (verifikator).

export const PROOF_CONTEXT = 'SAHIHSIGN/PUBLISH-KEY/v1';

export function proofMessage({ name, email = '', fingerprint, timestamp }) {
  return [
    PROOF_CONTEXT,
    `name:${name}`,
    `email:${email}`,
    `fingerprint:${fingerprint}`,
    `timestamp:${timestamp}`,
  ].join('\n');
}
