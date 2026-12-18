// Pembantu DOM kecil. Semua teks pengguna dimasukkan lewat textContent, bukan innerHTML.

export const $ = (selector, root = document) => root.querySelector(selector);

export function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value == null || value === false) continue;
    // Gaya lewat CSSOM (style.cssText), bukan atribut HTML: CSP `style-src 'self'` memblokir atribut inline.
    if (key === 'style') node.style.cssText = value;
    else if (key === 'class') node.className = value;
    else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (key === 'dataset') Object.assign(node.dataset, value);
    else node.setAttribute(key, value === true ? '' : value);
  }
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

export function clear(node) {
  node.replaceChildren();
}

export function download(filename, content, type = 'application/octet-stream') {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = el('a', { href: url, download: filename });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

let toastTimer;
export function toast(message, { error = false } = {}) {
  const node = $('#toast');
  node.textContent = message;
  node.classList.toggle('error', error);
  node.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { node.hidden = true; }, 3200);
}

/** Pasang dropzone berkas: klik untuk memilih, atau seret dan lepas. */
export function dropzone(node, input, onFile) {
  const pick = (file) => file && onFile(file);
  node.addEventListener('click', () => input.click());
  node.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      input.click();
    }
  });
  input.addEventListener('change', () => pick(input.files[0]));
  for (const type of ['dragenter', 'dragover']) {
    node.addEventListener(type, (e) => { e.preventDefault(); node.classList.add('over'); });
  }
  for (const type of ['dragleave', 'drop']) {
    node.addEventListener(type, (e) => { e.preventDefault(); node.classList.remove('over'); });
  }
  node.addEventListener('drop', (e) => pick(e.dataTransfer.files[0]));
}
