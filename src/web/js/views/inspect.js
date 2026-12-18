// Tampilan Inspeksi (edukatif): nilai mentah e, r, s, Q, jejak verifikasi, dan efek longsor.

import { el, $, clear, dropzone } from '../ui/dom.js';
import { state } from '../state.js';
import { sha256, differingBits } from '../crypto/hash.js';
import { pointHex, publicJwk } from '../crypto/ecdsa.js';
import { bytesToBase64 } from '../crypto/encoding.js';
import { parseSignatureFile } from '../crypto/signature-file.js';
import { readPublicKey } from '../crypto/keyfile.js';
import { traceVerify } from '../math/ecdsa-trace.js';

const session = { doc: null, sig: null, keyFile: null };

export function mount(root) {
  root.append(
    el('h1', {}, 'Inspeksi'),
    el('p', { class: 'lead' }, 'Lihat nilai di balik verifikasi: digest, r, s, titik publik Q, dan setiap langkah perhitungan.'),
    el('div', { id: 'inspect-body' }),
    el('div', { class: 'card', id: 'avalanche' }),
  );
  render();
  renderAvalanche();
}

function fileZone(label, accept, onLoad) {
  const input = el('input', { type: 'file', accept });
  const zone = el('div', { class: 'dropzone', tabindex: '0', role: 'button' }, label, input);
  dropzone(zone, input, onLoad);
  return zone;
}

function render() {
  const body = $('#inspect-body');
  clear(body);
  body.append(
    el('div', { class: 'grid-2' },
      el('div', { class: 'card' },
        el('h2', {}, 'Masukan'),
        fileZone('Dokumen', '', async (f) => {
          session.doc = new Uint8Array(await f.arrayBuffer());
          render();
        }),
        session.doc ? el('p', { class: 'file-meta' }, `${session.doc.length} byte dimuat`) : null,
        fileZone('Berkas tanda tangan (.sig.json / .sig)', '.json,.sig', async (f) => {
          session.sig = new Uint8Array(await f.arrayBuffer());
          render();
        }),
        session.sig ? el('p', { class: 'file-meta' }, 'Berkas tanda tangan dimuat') : null,
        fileZone('Kunci publik (opsional, jika tidak memakai kunci aktif)', '.pem,.json', async (f) => {
          session.keyFile = await readPublicKey(await f.text());
          render();
        }),
      ),
      el('div', { class: 'card' },
        el('h2', {}, 'Ringkasan'),
        el('p', { class: 'diff' }, 'Isi keduanya lalu lihat jejak perhitungan di bawah. Panel ini memakai data publik saja.'),
        el('div', { class: 'actions', style: 'margin-top:12px' },
          el('button', { class: 'btn', type: 'button', disabled: !(session.doc && session.sig), onclick: runInspect }, 'Hitung'),
        ),
      ),
    ),
    el('div', { id: 'inspect-out' }),
  );
}

async function resolvePublicKey() {
  if (session.keyFile) return session.keyFile;
  if (state.keyPair) return state.keyPair.publicKey;
  throw new Error('Pilih kunci publik atau buat kunci aktif terlebih dahulu');
}

async function runInspect() {
  const out = $('#inspect-out');
  clear(out);
  try {
    const publicKey = await resolvePublicKey();
    const { hex, bytes } = await sha256(session.doc);
    const { r, s } = parseSignatureFile(session.sig);
    const Q = pointHex(await publicJwk(publicKey));
    const trace = traceVerify(hex, r, s, Q);

    out.append(
      el('div', { class: 'card' },
        el('h2', {}, 'Nilai kriptografis'),
        el('dl', { class: 'kv' },
          el('dt', {}, 'e = SHA-256 (hex)'), el('dd', { class: 'hash', style: 'margin:0' }, hex),
          el('dt', {}, 'e (Base64)'), el('dd', { class: 'hash', style: 'margin:0' }, bytesToBase64(bytes)),
          el('dt', {}, 'r (hex)'), el('dd', { class: 'hash', style: 'margin:0' }, r),
          el('dt', {}, 's (hex)'), el('dd', { class: 'hash', style: 'margin:0' }, s),
          el('dt', {}, 'Q.x (hex)'), el('dd', { class: 'hash', style: 'margin:0' }, Q.x),
          el('dt', {}, 'Q.y (hex)'), el('dd', { class: 'hash', style: 'margin:0' }, Q.y),
        ),
      ),
      el('div', { class: 'card' },
        el('h2', {}, 'Jejak verifikasi'),
        el('ol', { class: 'steps', style: 'list-style:none;padding:0;margin:0' },
          trace.steps.map((step) => el('li', {},
            el('span', { class: 'label' }, step.label),
            el('span', { class: `value ${step.ok === true ? 'ok' : step.ok === false ? 'fail' : ''}` }, step.value),
          )),
        ),
        el('p', { class: 'diff', style: 'margin-top:14px' },
          'Hasil: ', el('strong', {}, trace.valid ? 'v = r, tanda tangan valid' : 'v ≠ r, tanda tangan tidak valid'),
        ),
      ),
    );
  } catch (err) {
    out.append(el('p', { class: 'note', style: 'border-color:#b91c1c' }, err.message));
  }
}

/* Efek longsor: ubah satu karakter, lalu bandingkan dua digest. */

function renderAvalanche() {
  const host = $('#avalanche');
  clear(host);
  const input = el('textarea', { id: 'av-text', rows: '3', 'aria-label': 'Teks uji' }, 'Kontrak sewa Rp10.000.000 per tahun.');
  host.append(
    el('h2', {}, 'Efek longsor'),
    el('p', { class: 'diff' }, 'Satu perubahan kecil pada teks harus mengubah sekitar separuh bit digest.'),
    input,
    el('div', { class: 'actions' },
      el('button', { class: 'btn', type: 'button', onclick: () => avalanche(input.value, 'char') }, 'Ubah 1 karakter'),
      el('button', { class: 'btn ghost', type: 'button', onclick: () => avalanche(input.value, 'space') }, 'Tambah 1 spasi'),
    ),
    el('div', { id: 'av-out', style: 'margin-top:16px' }),
  );
}

async function avalanche(text, mode) {
  const out = $('#av-out');
  clear(out);
  const changed = mode === 'space' ? `${text} ` : text.slice(0, -1) + (text.endsWith('a') ? 'b' : 'a');
  const [a, b] = await Promise.all([sha256(text), sha256(changed)]);
  const bits = differingBits(a.hex, b.hex);
  const pct = ((bits / 256) * 100).toFixed(1);
  const marked = (hex, other) => [...hex].map((ch, i) => (ch !== other[i] ? el('mark', {}, ch) : ch));
  out.append(
    el('label', {}, 'Digest teks asli'), el('p', { class: 'hash' }, a.hex),
    el('label', {}, mode === 'space' ? 'Digest setelah menambah spasi' : 'Digest setelah mengubah 1 karakter'),
    el('p', { class: 'hash' }, marked(b.hex, a.hex)),
    el('p', { class: 'diff' }, el('strong', {}, `${bits} dari 256 bit berbeda (${pct}%)`)),
    el('div', { class: 'bar', 'aria-hidden': 'true' }, el('span', { style: `width:${pct}%` })),
  );
}

export function refresh() {
  render();
}
