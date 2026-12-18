// Tampilan Tandatangani (peran Alice): dokumen dan kunci privat dimuat di browser,
// lalu hash SHA-256 dan tanda tangan ECDSA dihitung secara lokal.

import { el, $, clear, download, dropzone, toast } from '../ui/dom.js';
import { state, update } from '../state.js';
import { sha256 } from '../crypto/hash.js';
import { sign, publicJwk, fingerprint, pointHex } from '../crypto/ecdsa.js';
import { buildSignatureFile, toDer } from '../crypto/signature-file.js';
import { readPrivateKey, PassphraseRequiredError } from '../crypto/keyfile.js';
import { cryptoPanel } from '../ui/crypto-panel.js';

const session = { doc: null, keyStatus: '', signerName: '', result: null };

export function mount(root) {
  root.append(
    el('h1', {}, 'Tandatangani dokumen'),
    el('p', { class: 'lead' }, 'Dokumen dan kunci privat tidak pernah dikirim ke server. Semua perhitungan berjalan di browser ini.'),
    el('div', { id: 'sign-body' }),
  );
  render();
}

function step(n, title, done) {
  return el('div', { class: 'card' },
    el('h2', {}, el('span', { class: `step-no ${done ? 'done' : ''}` }, done ? '✓' : String(n)), ' ', title),
  );
}

function render() {
  const body = $('#sign-body');
  clear(body);
  const key = state.keyPair;
  session.signerName ||= key?.name ?? '';

  // Langkah 1: dokumen
  const docInput = el('input', { type: 'file' });
  const docZone = el('div', { class: 'dropzone', tabindex: '0', role: 'button' }, 'Seret dokumen ke sini, atau klik untuk memilih', docInput);
  dropzone(docZone, docInput, loadDocument);
  const card1 = step(1, 'Pilih dokumen', !!session.doc);
  card1.append(
    docZone,
    session.doc
      ? el('p', { class: 'file-meta' }, `${session.doc.name} · ${session.doc.size.toLocaleString('id-ID')} byte · SHA-256 dihitung`)
      : el('p', { class: 'file-meta' }, 'Format apa pun: PDF, DOCX, gambar, atau TXT. Dokumen tidak diubah.'),
  );

  // Langkah 2: kunci privat
  const passInput = el('input', { type: 'password', id: 'sign-pass', placeholder: 'hanya jika kunci terenkripsi', autocomplete: 'off' });
  const keyInput = el('input', { type: 'file', accept: '.pem,.json,.jwk,application/json' });
  const keyZone = el('div', { class: 'dropzone', tabindex: '0', role: 'button' }, 'Seret kunci privat (.pem, .jwk, atau .enc.json)', keyInput);
  dropzone(keyZone, keyInput, (file) => loadKey(file, passInput.value));
  const card2 = step(2, 'Kunci privat penandatangan', !!key);
  card2.append(...[
    key
      ? el('p', { class: 'file-meta' }, `Kunci aktif: ${key.name} · ${key.fingerprint.slice(0, 23)}…`)
      : el('p', { class: 'file-meta' }, 'Belum ada kunci. Unggah berkas kunci privat Anda, atau buat di menu Kunci.'),
    keyZone,
    el('label', { for: 'sign-pass' }, 'Kata sandi (jika terenkripsi)'),
    passInput,
    session.keyStatus ? el('p', { class: 'note' }, session.keyStatus) : null,
  ].filter(Boolean));

  // Langkah 3: tanda tangani
  const nameInput = el('input', { type: 'text', id: 'sign-name', value: session.signerName, placeholder: 'Nama penandatangan', maxlength: '80' });
  nameInput.addEventListener('input', () => { session.signerName = nameInput.value; });
  const signButton = el('button', {
    class: 'btn', type: 'button', disabled: !(session.doc && key && session.signerName.trim()), onclick: onSign,
  }, 'Tandatangani dokumen');
  const card3 = step(3, 'Tandatangani', !!session.result);
  card3.append(
    el('label', { for: 'sign-name' }, 'Nama penandatangan (dicantumkan di berkas tanda tangan)'),
    nameInput,
    el('div', { class: 'actions' }, signButton),
  );

  body.append(card1, card2, card3);
  if (session.result) body.append(resultCard(session.result));
}

async function loadDocument(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const { hex } = await sha256(bytes);
  session.doc = { name: file.name, size: file.size, type: file.type, bytes, digestHex: hex };
  session.result = null;
  render();
}

async function loadKey(file, passphrase) {
  try {
    const pair = await readPrivateKey(await file.text(), passphrase);
    const jwk = await publicJwk(pair.publicKey);
    const fp = await fingerprint(pair.publicKey);
    update({
      keyPair: { ...pair, jwk, fingerprint: fp, name: session.signerName.trim() || 'Penandatang', email: '', exportable: false },
    });
    session.keyStatus = '';
    session.result = null;
    toast('Kunci privat dimuat');
  } catch (err) {
    session.keyStatus = err instanceof PassphraseRequiredError
      ? 'Kunci ini terenkripsi. Isi kata sandi, lalu seret berkas kunci lagi.'
      : err.message;
    toast(session.keyStatus, { error: true });
  }
  render();
}

async function onSign() {
  const key = state.keyPair;
  if (!session.doc || !key) return;
  try {
    const { privateKey, publicKey, jwk, fingerprint: fp, email } = key;
    const name = session.signerName.trim();
    const signature = await sign(privateKey, session.doc.bytes);
    const signer = {
      name,
      email: email || undefined,
      fingerprint: fp,
      publicKey: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y },
    };
    const json = buildSignatureFile({
      document: { name: session.doc.name, size: session.doc.size, type: session.doc.type, sha256: session.doc.digestHex },
      digestHex: session.doc.digestHex,
      signature,
      signer,
    });
    session.result = {
      fileName: session.doc.name,
      digestHex: session.doc.digestHex,
      r: signature.r,
      s: signature.s,
      Q: pointHex(jwk),
      signer: name,
      timestamp: json.timestamp,
      der: toDer(signature.raw),
      json,
    };
    render();
    toast('Dokumen berhasil ditandatangani');
  } catch (err) {
    toast(err.message, { error: true });
  }
}

function resultCard(res) {
  const base = res.fileName.replace(/\.[^.]+$/, '') || 'dokumen';
  return el('div', { class: 'card result-card' },
    el('div', { class: 'verdict ok' },
      el('span', { class: 'mark', 'aria-hidden': 'true' }, '✓'),
      el('div', {}, 'Tanda tangan dibuat', el('small', {}, `Penandatang: ${res.signer} · ${new Date(res.timestamp).toLocaleString('id-ID')}`)),
    ),
    el('div', { class: 'actions' },
      el('button', {
        class: 'btn', type: 'button',
        onclick: () => download(`${base}.sig.json`, JSON.stringify(res.json, null, 2), 'application/json'),
      }, 'Unduh .sig.json'),
      el('button', {
        class: 'btn ghost', type: 'button',
        onclick: () => download(`${base}.sig`, res.der, 'application/octet-stream'),
      }, 'Unduh .sig (DER)'),
    ),
    el('p', { class: 'note' }, 'Kirim dokumen asli beserta berkas tanda tangan ini. Dokumen itu sendiri tidak perlu diubah.'),
    cryptoPanel({
      title: 'Nilai kriptografi hasil penandatanganan',
      values: [
        { label: 'e = SHA-256(dokumen)', hex: res.digestHex, note: 'digest' },
        { label: 'r', hex: res.r, note: 'komponen tanda tangan' },
        { label: 's', hex: res.s, note: 'komponen tanda tangan' },
        { label: 'Q.x', hex: res.Q.x, note: 'kunci publik' },
        { label: 'Q.y', hex: res.Q.y, note: 'kunci publik' },
      ],
    }),
  );
}

export function refresh() {
  render();
}
