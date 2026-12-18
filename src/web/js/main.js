// Navigasi antar-tampilan. Tiap tampilan dipasang saat pertama kali dibuka.

import { $ } from './ui/dom.js';
import { subscribe } from './state.js';
import * as keys from './views/keys.js';
import * as sign from './views/sign.js';
import * as verify from './views/verify.js';
import * as inspect from './views/inspect.js';
import * as directory from './views/directory.js';

const views = { keys, sign, verify, inspect, directory };
const mounted = new Set();

function show(name) {
  for (const tab of document.querySelectorAll('[data-tab]')) {
    tab.setAttribute('aria-selected', String(tab.dataset.tab === name));
  }
  for (const section of document.querySelectorAll('[data-view]')) {
    section.hidden = section.dataset.view !== name;
  }
  if (!mounted.has(name)) {
    views[name].mount($(`#view-${name}`));
    mounted.add(name);
  }
}

document.querySelector('.tabs').addEventListener('click', (event) => {
  const tab = event.target.closest('[data-tab]');
  if (tab) show(tab.dataset.tab);
});

// Kunci aktif berubah: perbarui kartu kunci dan tampilan yang bergantung padanya.
subscribe(() => {
  for (const name of ['keys', 'sign']) if (mounted.has(name)) views[name].refresh();
});

show('keys');
