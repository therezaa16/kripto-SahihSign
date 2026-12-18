// Tampilan Kunci: membuat, memuat, mengunduh, dan menerbitkan pasangan kunci.

import { el, $, clear, download, dropzone, toast } from '../ui/dom.js';
import { state, update } from '../state.js';
import { generateKeyPair, publicSpkiPem, publicJwk, fingerprint } from '../crypto/ecdsa.js';
import { privatePem, encryptPrivateKey, readPrivateKey, PassphraseRequiredError } from '../crypto/keyfile.js';
import { publishKey } from '../directory.js';

export function mount(root) {
  root.append(
    el('h1', {}, 'Kunci'),
    el('p', { class: 'lead' }, 'Kunci privat tetap di browser ini. Hanya kunci publik yang boleh dibagikan.'),
    el('div', { class: 'grid-2' },
      el('div', { class: 'card' }, el('h2', {}, '1. Buat pasangan kunci baru'), generateForm()),
      el('div', { class: 'card' }, el('h2', {}, '2. Atau muat kunci yang ada'), importForm()),
    ),
    el('div', { id: 'active-key' }),
  );
  renderActive();
}

function generateForm() {
  const name = el('input', { type: 'text', id: 'gen-name', placeholder: 'Contoh: Eliza', maxlength: '80', required: true });
  const email = el('input', { type: 'email', id: 'gen-email', placeholder: 'opsional' });
  const button = el('button', { class: 'btn', type: 'button' }, 'Buat kunci P-256');
  button.addEventListener('click', async () => {
    if (!name.value.trim()) return toast('Isi nama terlebih dahulu', { error: true });
    button.disabled = true;
    try {
      const pair = await generateKeyPair();
      const jwk = await publicJwk(pair.publicKey);
      update({
        keyPair: {
          privateKey: pair.privateKey,
          publicKey: pair.publicKey,
          jwk,
          fingerprint: await fingerprint(pair.publicKey),
          name: name.value.trim(),
          email: email.value.trim(),
          exportable: true,
        },
      });
      toast('Pasangan kunci dibuat');
    } catch (err) {
      toast(err.message, { error: true });
    } finally {
      button.disabled = false;
    }
  });
  return el('form', { onsubmit: (e) => e.preventDefault() },
    el('label', { for: 'gen-name' }, 'Nama pemilik'), name,
    el('label', { for: 'gen-email' }, 'Email'), email,
    button,
  );
}

function importForm() {
  const input = el('input', { type: 'file', accept: '.pem,.json,.jwk,application/json,application/x-pem-file' });
  const zone = el('div', { class: 'dropzone', tabindex: '0', role: 'button' }, 'Seret berkas kunci privat ke sini, atau klik untuk memilih', input);
  const pass = el('input', { type: 'password', id: 'import-pass', placeholder: 'hanya jika kunci terenkripsi', autocomplete: 'off' });
  const status = el('p', { class: 'file-meta', 'aria-live': 'polite' }, 'Format: PEM, JWK, atau JWK terenkripsi (.json).');

  dropzone(zone, input, async (file) => {
    status.textContent = `Membaca ${file.name}…`;
    try {
      const keyPair = await readPrivateKey(await file.text(), pass.value);
      update({
        keyPair: {
          ...keyPair,
          jwk: await publicJwk(keyPair.publicKey),
          fingerprint: await fingerprint(keyPair.publicKey),
          name: $('#gen-name')?.value.trim() || 'Pemilik kunci',
          email: $('#gen-email')?.value.trim() || '',
          exportable: false,
        },
      });
      status.textContent = `Dimuat: ${file.name}`;
      toast('Kunci berhasil dimuat');
    } catch (err) {
      status.textContent = err instanceof PassphraseRequiredError
        ? 'Kunci ini terenkripsi. Isi kata sandi lalu pilih berkas lagi.'
        : err.message;
      toast(status.textContent, { error: true });
    }
  });

  return el('div', {}, zone, el('label', { for: 'import-pass' }, 'Kata sandi (opsional)'), pass, status);
}

function renderActive() {
  const host = $('#active-key');
  clear(host);
  const key = state.keyPair;
  if (!key) {
    host.append(el('div', { class: 'card empty' }, 'Belum ada kunci aktif. Buat atau muat kunci untuk mulai.'));
    return;
  }

  const passInput = el('input', { type: 'password', id: 'export-pass', placeholder: 'kata sandi (min. 8 karakter)', autocomplete: 'new-password' });
  const exportButtons = key.exportable
    ? [
        el('button', { class: 'btn ghost', type: 'button', onclick: exportPrivate }, 'Unduh kunci privat'),
        el('button', { class: 'btn ghost', type: 'button', onclick: exportEncrypted }, 'Unduh terenkripsi'),
      ]
    : [];

  host.append(
    el('div', { class: 'card' },
      el('h2', {}, 'Kunci aktif'),
      el('dl', { class: 'kv' },
        el('dt', {}, 'Pemilik'), el('dd', {}, key.name + (key.email ? ` · ${key.email}` : '')),
        el('dt', {}, 'Sidik jari'), el('dd', { class: 'hash', style: 'margin:0' }, key.fingerprint),
        el('dt', {}, 'Kurva'), el('dd', {}, 'NIST P-256 (secp256r1)'),
      ),
      el('div', { class: 'actions', style: 'margin-top:18px' },
        el('button', { class: 'btn', type: 'button', onclick: exportPublic }, 'Unduh kunci publik (.pem)'),
        el('button', { class: 'btn', type: 'button', id: 'publish-btn', onclick: publish }, 'Terbitkan ke direktori'),
      ),
    ),
    key.exportable
      ? el('div', { class: 'card' },
          el('h2', {}, 'Simpan kunci privat'),
          el('p', { class: 'note' }, 'Kunci privat tidak disimpan di server. Simpan berkasnya dengan aman; jika hilang, dokumen tidak bisa ditandatangani ulang dengan kunci ini.'),
          passInput,
          el('div', { class: 'actions' }, exportButtons),
        )
      : el('p', { class: 'note' }, 'Kunci ini dimuat dari berkas, sehingga tidak diunduh ulang. Kunci tetap dapat dipakai untuk menandatangani dan menerbitkan.'),
  );

  async function exportPrivate() {
    download('kunci-privat.pem', await privatePem(key.privateKey), 'application/x-pem-file');
  }
  async function exportEncrypted() {
    const pass = $('#export-pass').value;
    try {
      const file = await encryptPrivateKey(key.privateKey, pass);
      download('kunci-privat.enc.json', JSON.stringify(file, null, 2), 'application/json');
    } catch (err) {
      toast(err.message, { error: true });
    }
  }
  async function exportPublic() {
    download('kunci-publik.pem', await publicSpkiPem(key.publicKey), 'application/x-pem-file');
  }
  async function publish() {
    const btn = $('#publish-btn');
    btn.disabled = true;
    try {
      await publishKey(key);
      toast('Kunci terbit di direktori');
    } catch (err) {
      toast(err.message, { error: true });
    } finally {
      btn.disabled = false;
    }
  }
}

export function refresh() {
  renderActive();
}
