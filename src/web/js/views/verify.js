// Tampilan Verifikasi (peran Bob): memeriksa dokumen, tanda tangan, dan kunci publik.

import { el, $, clear, dropzone, toast } from '../ui/dom.js';
import { state } from '../state.js';
import { sha256, differingBits } from '../crypto/hash.js';
import { verify, fingerprint, publicJwk, pointHex } from '../crypto/ecdsa.js';
import { parseSignatureFile } from '../crypto/signature-file.js';
import { readPublicKey } from '../crypto/keyfile.js';
import { listEntries } from '../directory.js';
import { cryptoPanel } from '../ui/crypto-panel.js';

const session = { doc: null, sig: null, file: null, dirEntries: [], keyChoice: null, result: null };

export function mount(root) {
  root.append(
    el('h1', {}, 'Verifikasi dokumen'),
    el('p', { class: 'lead' }, 'Periksa dokumen, berkas tanda tangan, dan kunci publik penandatangan. Semua pemeriksaan berjalan di browser.'),
    el('div', { id: 'verify-body' }),
  );
  render();
  listEntries().then((entries) => { session.dirEntries = entries; render(); }).catch(() => {});
}

function fileZone(label, accept, onLoad) {
  const input = el('input', { type: 'file', accept });
  const zone = el('div', { class: 'dropzone', tabindex: '0', role: 'button' }, label, input);
  dropzone(zone, input, onLoad);
  return zone;
}

function defaultKeyChoice() {
  if (state.keyPair) return 'active';
  if (session.dirEntries[0]) return `dir:${session.dirEntries[0].fingerprint}`;
  return 'file';
}

function invalidate() {
  session.result = null;
  render();
}

function render() {
  const body = $('#verify-body');
  clear(body);
  session.keyChoice ??= defaultKeyChoice();

  const keySelect = el('select', {
    id: 'verify-key',
    class: 'select',
    onchange: (e) => { session.keyChoice = e.target.value; },
  },
    state.keyPair ? el('option', { value: 'active' }, `Kunci aktif · ${state.keyPair.name}`) : null,
    session.dirEntries.map((k) => el('option', { value: `dir:${k.fingerprint}` }, `${k.name} · ${k.fingerprint.slice(0, 17)}…`)),
    el('option', { value: 'file' }, 'Dari berkas kunci publik (di bawah)'),
  );
  keySelect.value = session.keyChoice;

  const ready = session.doc && session.sig;

  body.append(
    el('div', { class: 'card' },
      el('h2', {}, el('span', { class: `step-no ${session.doc ? 'done' : ''}` }, session.doc ? '✓' : '1'), ' Dokumen dan tanda tangan'),
      el('div', { class: 'grid-2' },
        el('div', {},
          fileZone('Dokumen yang akan diperiksa', '', async (f) => {
            session.doc = { name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) };
            invalidate();
          }),
          session.doc ? el('p', { class: 'file-meta' }, session.doc.name) : null,
        ),
        el('div', {},
          fileZone('Berkas tanda tangan (.sig.json atau .sig)', '.json,.sig', async (f) => {
            session.sig = { name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) };
            invalidate();
          }),
          session.sig ? el('p', { class: 'file-meta' }, session.sig.name) : null,
        ),
      ),
    ),
    el('div', { class: 'card' },
      el('h2', {}, el('span', { class: 'step-no' }, '2'), ' Kunci publik penandatangan'),
      keySelect,
      fileZone('Atau seret berkas kunci publik (.pem / .json)', '.pem,.json', async (f) => {
        try {
          session.file = await readPublicKey(await f.text());
          session.keyChoice = 'file';
          invalidate();
        } catch (err) {
          toast(err.message, { error: true });
        }
      }),
      el('div', { class: 'actions' },
        el('button', { class: 'btn', type: 'button', disabled: !ready, onclick: runVerify }, 'Verifikasi'),
      ),
    ),
    session.result ? resultPanel(session.result) : el('div', { class: 'card empty' }, 'Lengkapi dokumen, tanda tangan, dan kunci publik, lalu tekan Verifikasi.'),
  );
}

async function resolveKey() {
  const choice = session.keyChoice;
  if (choice === 'file') {
    if (!session.file) throw new Error('Pilih berkas kunci publik terlebih dahulu');
    return session.file;
  }
  if (choice === 'active') return state.keyPair.publicKey;
  const entry = session.dirEntries.find((k) => `dir:${k.fingerprint}` === choice);
  if (!entry) throw new Error('Kunci tidak ditemukan');
  return readPublicKey(JSON.stringify(entry.publicKey));
}

async function runVerify() {
  try {
    const publicKey = await resolveKey();
    const { hex: computed } = await sha256(session.doc.bytes);
    const parsed = parseSignatureFile(session.sig.bytes);
    const valid = await verify(publicKey, session.doc.bytes, parsed.r, parsed.s);
    const recorded = parsed.meta?.document?.sha256 ?? null;

    let verdict;
    if (valid) verdict = 'authentic';
    else if (recorded && recorded !== computed) verdict = 'modified';
    else verdict = 'forged';

    session.result = {
      verdict,
      computed,
      recorded,
      r: parsed.r,
      s: parsed.s,
      Q: pointHex(await publicJwk(publicKey)),
      keyFingerprint: await fingerprint(publicKey),
      signer: parsed.meta?.signer?.name ?? null,
      timestamp: parsed.meta?.timestamp ?? null,
    };
    render();
  } catch (err) {
    session.result = null;
    render();
    $('#verify-body').append(el('p', { class: 'note error' }, err.message));
  }
}

const VERDICTS = {
  authentic: {
    ok: true,
    title: 'VALID',
    text: 'Dokumen Asli & Utuh',
    note: 'Tanda tangan cocok dengan dokumen dan kunci publik ini. Dokumen tidak berubah sejak ditandatangani.',
  },
  modified: {
    ok: false,
    title: 'TIDAK VALID',
    text: 'Dokumen Telah Dimodifikasi',
    note: 'Hash dokumen berbeda dari hash yang tercatat di tanda tangan. Penyebabnya bisa perubahan pada dokumen, atau berkas tanda tangan milik dokumen lain.',
  },
  forged: {
    ok: false,
    title: 'TIDAK VALID',
    text: 'Tanda Tangan Palsu atau Tidak Cocok',
    note: 'Tanda tangan tidak dapat diverifikasi dengan kunci publik ini. Periksa apakah kunci yang dipilih benar-benar milik penandatangan.',
  },
};

function resultPanel(res) {
  const v = VERDICTS[res.verdict];
  const diff = res.recorded ? differingBits(res.computed, res.recorded) : null;

  const hashRows = res.recorded
    ? [
        el('label', {}, 'Hash tercatat di tanda tangan'),
        el('p', { class: 'hash' }, res.recorded),
        el('label', {}, 'Hash dokumen ini (bit yang berbeda ditandai)'),
        el('p', { class: 'hash' }, highlighted(res.computed, res.recorded)),
        el('p', { class: 'diff' }, el('strong', {}, `${diff} dari 256 bit`), ' berbeda.'),
      ]
    : [
        el('label', {}, 'Hash dokumen ini'),
        el('p', { class: 'hash' }, res.computed),
      ];

  return el('div', { class: 'card result-card' },
    el('div', { class: `verdict ${v.ok ? 'ok' : 'bad'}` },
      el('span', { class: 'mark', 'aria-hidden': 'true' }, v.ok ? '✓' : '✕'),
      el('div', {}, v.title, el('small', {}, v.text)),
    ),
    el('p', { class: 'note' }, v.note),
    el('dl', { class: 'kv' },
      el('dt', {}, 'Penandatang'), el('dd', {}, res.signer ?? 'Tidak tercantum di berkas'),
      el('dt', {}, 'Waktu tanda tangan'), el('dd', {}, res.timestamp ? new Date(res.timestamp).toLocaleString('id-ID') : 'Tidak tercantum di berkas'),
      el('dt', {}, 'Sidik jari kunci'), el('dd', { class: 'hash' }, res.keyFingerprint),
    ),
    el('div', { class: 'stack' }, hashRows),
    cryptoPanel({
      title: 'Nilai kriptografi yang diverifikasi',
      values: [
        { label: 'e′ = SHA-256(dokumen ini)', hex: res.computed, note: 'digest' },
        { label: 'r', hex: res.r, note: 'dari berkas tanda tangan' },
        { label: 's', hex: res.s, note: 'dari berkas tanda tangan' },
        { label: 'Q.x', hex: res.Q.x, note: 'kunci publik' },
        { label: 'Q.y', hex: res.Q.y, note: 'kunci publik' },
      ],
    }),
    el('p', { class: 'note' }, 'Langkah perhitungan v = r lengkap ada di menu Inspeksi.'),
  );
}

function highlighted(computed, recorded) {
  return el('span', {}, [...computed].map((ch, i) => (ch !== recorded[i] ? el('mark', {}, ch) : ch)));
}

export function refresh() {
  render();
}
