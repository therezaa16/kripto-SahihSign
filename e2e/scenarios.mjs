/**
 * Uji end-to-end di Chromium (Playwright) untuk tiga skenario wajib,
 * sekaligus menghasilkan tangkapan layar untuk laporan.
 *
 *   npm run e2e
 *
 * Membutuhkan Playwright dan Chromium. Jika Playwright berada di lokasi lain,
 * isi PLAYWRIGHT_PATH. Jika Chromium tidak terpasang otomatis, isi CHROME_PATH.
 */
import { createRequire } from 'node:module';
import { mkdtempSync, mkdirSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateKeyPairSync } from 'node:crypto';
import { createApp } from '../src/server/app.js';

const require = createRequire(import.meta.url);
const playwrightPath = process.env.PLAYWRIGHT_PATH ?? 'playwright';
const { chromium } = require(playwrightPath);

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SHOTS = join(ROOT, 'docs', 'screenshots');
const SAMPLES = join(ROOT, 'samples');
const WORK = mkdtempSync(join(tmpdir(), 'sahihsign-e2e-'));
mkdirSync(SHOTS, { recursive: true });

const app = createApp({ dataFile: join(WORK, 'keys.json') });
await app.store.load();
await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
const BASE = `http://127.0.0.1:${app.server.address().port}/`;

const results = [];
const check = (name, ok) => {
  results.push({ name, ok });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`);
};

// Kunci publik milik orang lain untuk skenario 3.
const other = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const otherPem = join(WORK, 'kunci-lain.pub.pem');
writeFileSync(otherPem, other.publicKey.export({ type: 'spki', format: 'pem' }));

const launchOptions = { headless: true };
if (process.env.CHROME_PATH || existsSync('/usr/bin/google-chrome')) {
  launchOptions.executablePath = process.env.CHROME_PATH ?? '/usr/bin/google-chrome';
}
const browser = await chromium.launch(launchOptions);
const page = await browser.newPage({ viewport: { width: 1100, height: 820 } });
const consoleErrors = [];
page.on('console', (m) => { if (m.type() === 'error') consoleErrors.push(m.text()); });
page.on('pageerror', (e) => consoleErrors.push(e.message));

const shot = async (name) => {
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.waitForTimeout(250);
  await page.screenshot({ path: join(SHOTS, name), fullPage: true });
};
const tab = (name) => page.locator(`[data-tab="${name}"]`).click();

try {
  await page.goto(BASE);

  // 1. Buat kunci
  await page.fill('#gen-name', 'Alice');
  await page.getByRole('button', { name: 'Buat kunci P-256' }).click();
  await page.getByText('Kunci aktif').waitFor();
  check('kunci P-256 dibuat dan sidik jari tampil', (await page.locator('#active-key .hash').first().textContent()).includes(':'));
  await shot('01-kunci.png');

  // 2. Ekspor kunci privat terenkripsi, lalu muat kembali di langkah Tandatangani
  await page.fill('#export-pass', 'rahasia-123');
  const [encDownload] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Unduh terenkripsi' }).click(),
  ]);
  const encKeyPath = join(WORK, 'alice.enc.json');
  await encDownload.saveAs(encKeyPath);

  await tab('sign');
  await page.fill('#sign-pass', 'rahasia-123');
  await page.locator('#sign-body input[type=file]').nth(1).setInputFiles(encKeyPath);
  await page.getByText('Kunci aktif: Alice').waitFor();
  check('tandatangani: kunci terenkripsi dimuat dengan kata sandi', true);

  // 3. Tandatangani kontrak asli dan memo (untuk skenario 3b)
  const docInput = page.locator('#sign-body input[type=file]').nth(0);
  await docInput.setInputFiles(join(SAMPLES, 'kontrak.txt'));
  await page.getByRole('button', { name: 'Tandatangani dokumen' }).click();
  await page.getByText('Tanda tangan dibuat').waitFor();
  check('tandatangani: panel nilai kriptografi (hex dan Base64) tampil', (await page.locator('.panel').first().count()) === 1
    && (await page.locator('.panel .tag').first().textContent()) === 'hex');
  const [kontrakSig] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Unduh .sig.json' }).click(),
  ]);
  const kontrakSigPath = join(WORK, 'kontrak.sig.json');
  await kontrakSig.saveAs(kontrakSigPath);
  await shot('02-tandatangani.png');

  await docInput.setInputFiles(join(SAMPLES, 'memo.txt'));
  await page.getByRole('button', { name: 'Tandatangani dokumen' }).click();
  await page.getByText('Tanda tangan dibuat').waitFor();
  const [memoSig] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: 'Unduh .sig.json' }).click(),
  ]);
  const memoSigPath = join(WORK, 'memo.sig.json');
  await memoSig.saveAs(memoSigPath);

  // 3. Skenario 1: dokumen asli → VALID
  await tab('verify');
  const docIn = page.locator('#verify-body input[type=file]').nth(0);
  const sigIn = page.locator('#verify-body input[type=file]').nth(1);
  const keyIn = page.locator('#verify-body input[type=file]').nth(2);
  await docIn.setInputFiles(join(SAMPLES, 'kontrak.txt'));
  await sigIn.setInputFiles(kontrakSigPath);
  await page.getByRole('button', { name: 'Verifikasi' }).click();
  const valid = await page.locator('#verify-body .verdict').textContent();
  check('skenario 1: dokumen asli menghasilkan VALID', valid.includes('VALID') && valid.includes('Dokumen Asli & Utuh'));
  check('verifikasi: panel e, r, s, Q tampil dengan Base64', (await page.getByText('Q.x').count()) > 0
    && (await page.locator('#verify-body .tag').filter({ hasText: 'b64' }).count()) > 0);
  await shot('03-skenario1-valid.png');

  // 4. Skenario 2: satu karakter diubah → TIDAK VALID
  for (const file of ['kontrak-dimodifikasi-1-karakter.txt', 'kontrak-dimodifikasi-1-spasi.txt']) {
    await docIn.setInputFiles(join(SAMPLES, file));
    await page.getByRole('button', { name: 'Verifikasi' }).click();
    const text = await page.locator('#verify-body .verdict').textContent();
    check(`skenario 2: ${file} → TIDAK VALID (dimodifikasi)`, text.includes('TIDAK VALID') && text.includes('Dimodifikasi'));
  }
  await docIn.setInputFiles(join(SAMPLES, 'kontrak-dimodifikasi-1-karakter.txt'));
  await page.getByRole('button', { name: 'Verifikasi' }).click();
  await page.locator('.hash mark').first().waitFor();
  check('skenario 2: karakter yang berbeda ditandai', (await page.locator('.hash mark').count()) > 0);
  await shot('04-skenario2-modifikasi.png');

  // 5. Skenario 3a: kunci publik salah → TIDAK VALID
  await docIn.setInputFiles(join(SAMPLES, 'kontrak.txt'));
  await page.locator('#verify-key').selectOption('file');
  await keyIn.setInputFiles(otherPem);
  await page.getByRole('button', { name: 'Verifikasi' }).click();
  const wrongKey = await page.locator('#verify-body .verdict').textContent();
  check('skenario 3a: kunci publik salah → TIDAK VALID', wrongKey.includes('TIDAK VALID') && wrongKey.includes('Palsu'));
  await shot('05-skenario3-kunci-salah.png');

  // 6. Skenario 3b: tanda tangan dari dokumen lain → TIDAK VALID
  await page.locator('#verify-key').selectOption('active');
  await docIn.setInputFiles(join(SAMPLES, 'kontrak.txt'));
  await sigIn.setInputFiles(memoSigPath);
  await page.getByRole('button', { name: 'Verifikasi' }).click();
  const otherSig = await page.locator('#verify-body .verdict').textContent();
  check('skenario 3b: tanda tangan dokumen lain → TIDAK VALID', otherSig.includes('TIDAK VALID'));

  // 7. Inspeksi: nilai mentah dan jejak verifikasi
  await sigIn.setInputFiles(kontrakSigPath);
  await tab('inspect');
  await page.locator('#inspect-body input[type=file]').nth(0).setInputFiles(join(SAMPLES, 'kontrak.txt'));
  await page.locator('#inspect-body input[type=file]').nth(1).setInputFiles(kontrakSigPath);
  await page.getByRole('button', { name: 'Hitung' }).click();
  await page.getByText('tanda tangan valid').waitFor();
  check('inspeksi: jejak verifikasi menghasilkan v = r', true);
  await page.getByRole('button', { name: 'Ubah 1 karakter' }).click();
  await page.getByText(/bit berbeda/).waitFor();
  check('inspeksi: efek longsor dihitung', (await page.getByText(/bit berbeda/).textContent()).includes('256'));
  await shot('06-inspeksi.png');

  // 8. Terbitkan kunci ke direktori
  await tab('keys');
  await page.getByRole('button', { name: 'Terbitkan ke direktori' }).click();
  await page.getByText('Kunci terbit di direktori').waitFor();
  await tab('directory');
  await page.getByRole('cell', { name: 'Alice' }).waitFor();
  check('direktori: kunci Alice tampil setelah diterbitkan', true);
  await shot('07-direktori.png');

  check('tanpa error di konsol browser', consoleErrors.length === 0);
  if (consoleErrors.length) console.log(consoleErrors.join('\n'));
} catch (err) {
  check(`uji berhenti: ${err.message.split('\n')[0]}`, false);
} finally {
  await browser.close();
  await new Promise((r) => app.server.close(r));
}

const passed = results.filter((r) => r.ok).length;
console.log(`\n${passed}/${results.length} pemeriksaan lulus. Tangkapan layar di docs/screenshots/.`);
process.exit(passed === results.length ? 0 : 1);
