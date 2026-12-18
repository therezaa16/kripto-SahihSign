// Penyimpanan direktori kunci publik dalam satu berkas JSON.
// Penulisan bersifat atomik (tmp + rename) dan diserialisasi agar tidak saling tindih.

import { readFile, writeFile, rename, mkdir } from 'node:fs/promises';
import { dirname } from 'node:path';

export function createKeyStore({ dataFile, maxKeys = 500 }) {
  let entries = [];
  let queue = Promise.resolve();

  const persist = () => {
    queue = queue.then(async () => {
      await mkdir(dirname(dataFile), { recursive: true });
      const tmp = `${dataFile}.${process.pid}.tmp`;
      await writeFile(tmp, JSON.stringify(entries, null, 2));
      await rename(tmp, dataFile);
    });
    return queue;
  };

  return {
    async load() {
      try {
        const parsed = JSON.parse(await readFile(dataFile, 'utf8'));
        entries = Array.isArray(parsed) ? parsed : [];
      } catch (err) {
        if (err.code !== 'ENOENT') console.warn('Direktori tidak dapat dibaca, mulai kosong:', err.message);
        entries = [];
      }
      return entries.length;
    },
    list() {
      return entries.map((e) => ({ ...e }));
    },
    has(fingerprint) {
      return entries.some((e) => e.fingerprint === fingerprint);
    },
    async add(entry) {
      if (entries.length >= maxKeys) throw new Error('Direktori sudah penuh');
      entries = [entry, ...entries];
      await persist();
      return { ...entry };
    },
    async reset() {
      entries = [];
      await persist();
    },
  };
}
