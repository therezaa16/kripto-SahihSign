// Perakitan aplikasi: rute API dan penyajian web statis.

import { createServer } from 'node:http';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { createKeyStore } from './store.js';
import { validatePublication, ValidationError } from './validate.js';
import { sendJson, readJson, createRateLimiter, HttpError } from './http.js';
import { createStaticServer } from './static.js';

const here = dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = join(here, '..', 'web');

export function createApp({ dataFile, maxKeys = 500, rateLimit = { max: 20, windowMs: 60_000 } } = {}) {
  const store = createKeyStore({ dataFile, maxKeys });
  const limiter = createRateLimiter(rateLimit);
  const serveStatic = createStaticServer(WEB_ROOT);

  async function route(req, res) {
    const { pathname } = new URL(req.url, 'http://localhost');

    if (pathname === '/api/health' && req.method === 'GET') {
      return sendJson(res, 200, { ok: true, keys: store.list().length });
    }

    if (pathname === '/api/keys') {
      if (req.method === 'GET') return sendJson(res, 200, { keys: store.list() });

      if (req.method === 'POST') {
        const ip = req.socket.remoteAddress ?? 'unknown';
        if (!limiter.allow(ip)) throw new HttpError(429, 'Terlalu banyak permintaan, coba lagi sebentar');
        const body = await readJson(req);
        let entry;
        try {
          entry = validatePublication(body);
        } catch (err) {
          if (err instanceof ValidationError) throw new HttpError(422, err.message);
          throw err;
        }
        if (store.has(entry.fingerprint)) throw new HttpError(409, 'Kunci ini sudah terdaftar');
        try {
          const saved = await store.add(entry);
          return sendJson(res, 201, { key: saved });
        } catch (err) {
          throw new HttpError(507, err.message);
        }
      }
      throw new HttpError(405, 'Metode tidak diizinkan');
    }

    if (pathname.startsWith('/api/')) throw new HttpError(404, 'Rute tidak ditemukan');
    if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'Metode tidak diizinkan');
    return serveStatic(req, res, pathname);
  }

  const server = createServer(async (req, res) => {
    try {
      await route(req, res);
    } catch (err) {
      const status = err instanceof HttpError ? err.status : 500;
      if (status === 500) console.error(err);
      if (!res.headersSent) {
        sendJson(res, status, { error: status === 500 ? 'Terjadi kesalahan di server' : err.message });
      }
    }
  });

  return { server, store };
}
