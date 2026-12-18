// Tampilan Direktori: daftar kunci publik yang sudah diterbitkan.

import { el, $, clear } from '../ui/dom.js';
import { listEntries } from '../directory.js';

export function mount(root) {
  root.append(
    el('h1', {}, 'Direktori kunci publik'),
    el('p', { class: 'lead' }, 'Siapa pun dapat memverifikasi tanda tangan dengan kunci publik dari daftar ini.'),
    el('div', { class: 'card' },
      el('div', { class: 'actions', style: 'justify-content:space-between;margin-bottom:12px' },
        el('h2', { style: 'margin:0' }, 'Kunci terdaftar'),
        el('button', { class: 'btn ghost small', type: 'button', onclick: load }, 'Muat ulang'),
      ),
      el('div', { id: 'dir-table' }),
    ),
  );
  load();
}

async function load() {
  const host = $('#dir-table');
  clear(host);
  host.append(el('p', { class: 'empty' }, 'Memuat…'));
  try {
    const keys = await listEntries();
    clear(host);
    if (!keys.length) {
      host.append(el('p', { class: 'empty' }, 'Belum ada kunci yang diterbitkan.'));
      return;
    }
    host.append(el('table', {},
      el('thead', {}, el('tr', {}, el('th', {}, 'Nama'), el('th', {}, 'Sidik jari'), el('th', {}, 'Diterbitkan'))),
      el('tbody', {}, keys.map((k) => el('tr', {},
        el('td', {}, k.name + (k.email ? `\n${k.email}` : '')),
        el('td', { class: 'mono' }, k.fingerprint),
        el('td', {}, new Date(k.publishedAt).toLocaleString('id-ID')),
      ))),
    ));
  } catch (err) {
    clear(host);
    host.append(el('p', { class: 'note', style: 'border-color:#b91c1c' }, err.message));
  }
}

export function refresh() {
  load();
}
