// Panel kriptografi: menampilkan nilai mentah dalam heksadesimal dan Base64, dengan tombol salin.
// Dipakai di Tandatangani dan Verifikasi agar nilai e, r, s, dan Q selalu terlihat.

import { el, toast } from './dom.js';
import { hexToBytes, bytesToBase64 } from '../crypto/encoding.js';

function copyButton(value, label) {
  return el('button', {
    class: 'btn ghost small copy',
    type: 'button',
    onclick: async () => {
      try {
        await navigator.clipboard.writeText(value);
        toast(`${label} disalin`);
      } catch {
        toast('Browser menolak akses clipboard', { error: true });
      }
    },
  }, 'Salin');
}

/**
 * @param {object} opts
 * @param {string} opts.title judul panel
 * @param {Array<{label: string, hex: string, note?: string}>} opts.values nilai yang ditampilkan
 */
export function cryptoPanel({ title, values }) {
  return el('details', { class: 'panel', open: true },
    el('summary', {}, title),
    el('div', { class: 'panel-body' },
      values.map(({ label, hex, note }) => {
        const b64 = bytesToBase64(hexToBytes(hex));
        return el('div', { class: 'crow' },
          el('div', { class: 'crow-head' },
            el('span', { class: 'clabel' }, label),
            note ? el('span', { class: 'cnote' }, note) : null,
          ),
          el('div', { class: 'cline' },
            el('span', { class: 'tag' }, 'hex'),
            el('code', { class: 'hash' }, hex),
            copyButton(hex, `${label} (hex)`),
          ),
          el('div', { class: 'cline' },
            el('span', { class: 'tag' }, 'b64'),
            el('code', { class: 'hash' }, b64),
            copyButton(b64, `${label} (Base64)`),
          ),
        );
      }),
    ),
  );
}
