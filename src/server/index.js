// Titik masuk server produksi. Port dan lokasi data diambil dari variabel lingkungan.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp } from './app.js';

const here = dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.PORT ?? 3000);
const dataFile = process.env.DATA_FILE ?? join(here, '..', '..', 'data', 'keys.json');

const { server, store } = createApp({ dataFile });
const count = await store.load();

server.listen(port, () => {
  console.log(`SahihSign berjalan di http://localhost:${port} (${count} kunci di direktori)`);
});
