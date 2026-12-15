import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(webRoot, '..');

function copyDir(src, dst) {
  if (!fs.existsSync(src)) {
    throw new Error(`Missing source directory: ${src}`);
  }
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const dstPath = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyDir(srcPath, dstPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

const wasmSrc = path.join(repoRoot, 'pkg', 'all');
const wasmGlueDst = path.join(webRoot, 'src', 'wasm');
fs.mkdirSync(wasmGlueDst, { recursive: true });
for (const file of ['binray_wasm.js', 'binray_wasm.d.ts']) {
  fs.copyFileSync(path.join(wasmSrc, file), path.join(wasmGlueDst, file));
}

copyDir(wasmSrc, path.join(webRoot, 'public', 'wasm'));
copyDir(path.join(repoRoot, 'samples', 'generated'), path.join(webRoot, 'public', 'samples'));
console.log('Synced WASM glue -> web/src/wasm, binary -> web/public/wasm, samples -> web/public/samples');
