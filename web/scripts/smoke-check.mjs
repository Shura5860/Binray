import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const distDir = path.resolve('dist');
const requiredFiles = [
  'index.html',
  'tr/index.html',
  '404.html',
  'tr/404/index.html',
  'privacy/index.html',
  'tr/privacy/index.html',
  'terms/index.html',
  'tr/terms/index.html',
  'inspect/elf-pe-binary/index.html',
  'inspect/pcap-viewer/index.html',
  'inspect/sqlite-viewer/index.html',
  'inspect/gguf-model/index.html',
  'inspect/pdf-security/index.html',
  'sandbox/detonate/index.html',
  'tr/inspect/elf-pe-binary/index.html',
  'tr/sandbox/detonate/index.html',
  'sitemap.xml',
  'robots.txt',
  '_headers',
  '.well-known/security.txt',
  'manifest.webmanifest',
  'favicon.svg',
  'apple-touch-icon.png',
  'og-image.png',
  'brand/logo.svg',
  'brand/logo-light.svg',
  'images/pipeline-apparatus.webp',
  'wasm/binray_wasm_bg.wasm',
  'samples/manifest.json',
  'scripts/theme-init.js',
  'scripts/shell-init.js',
];

for (const rel of requiredFiles) {
  const full = path.join(distDir, rel);
  assert.ok(fs.existsSync(full), `Missing built file: ${rel}`);
  assert.ok(fs.statSync(full).size > 0, `Empty built file: ${rel}`);
}

const homeHtml = fs.readFileSync(path.join(distDir, 'index.html'), 'utf8');
assert.ok(homeHtml.includes('property="og:image"'), 'Missing og:image on home');
assert.ok(homeHtml.includes('application/ld+json'), 'Missing JSON-LD on home');
assert.ok(homeHtml.includes('hreflang="x-default"'), 'Missing x-default hreflang on home');
assert.ok(homeHtml.includes('id="main-content"'), 'Missing main landmark id');

const elfHtml = fs.readFileSync(path.join(distDir, 'inspect/elf-pe-binary/index.html'), 'utf8');
assert.ok(elfHtml.includes('FAQPage'), 'Missing FAQPage JSON-LD on inspector');

const headersText = fs.readFileSync(path.join(distDir, '_headers'), 'utf8');
assert.ok(headersText.includes('Strict-Transport-Security:'), 'Missing HSTS header in _headers');
const cspLine = headersText.split('\n').find((l) => l.includes('Content-Security-Policy:')) ?? '';
assert.ok(!cspLine.includes("connect-src 'self' https: wss:"), 'Wildcard connect-src must be removed');
const scriptSrc = cspLine.match(/script-src[^;]+/)?.[0] ?? '';
assert.ok(!scriptSrc.includes("'unsafe-inline'"), 'script-src must not allow unsafe-inline');

function walkHtml(dir) {
  const out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...walkHtml(full));
    else if (ent.name.endsWith('.html')) out.push(full);
  }
  return out;
}

for (const file of walkHtml(distDir)) {
  const html = fs.readFileSync(file, 'utf8');
  for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
    const attrs = m[1];
    const body = m[2];
    if (attrs.includes('src=') || attrs.includes('application/ld+json')) continue;
    const hash = `'sha256-${crypto.createHash('sha256').update(body).digest('base64')}'`;
    assert.ok(scriptSrc.includes(hash), `Unauthorized inline <script> in ${path.relative(distDir, file)}: ${hash}`);
  }
}

console.log(`Smoke check passed (${requiredFiles.length} build outputs, CSP hashes & SEO verified).`);
