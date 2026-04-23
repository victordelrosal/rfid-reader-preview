#!/usr/bin/env node
/**
 * Build for RFID-preview.
 * Encrypts src/slides.html with AES-256-GCM + PBKDF2-SHA256 (200k iterations)
 * keyed from PIN in .env. Output: index.html with ciphertext inlined.
 */

import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { webcrypto as crypto } from 'node:crypto';

const __dirname = dirname(fileURLToPath(import.meta.url));

const envPath = join(__dirname, '.env');
if (!existsSync(envPath)) {
  console.error('ERROR: .env not found. Create one with PIN=xxxx');
  process.exit(1);
}
const env = Object.fromEntries(
  readFileSync(envPath, 'utf8')
    .split('\n')
    .filter((l) => l.trim() && !l.startsWith('#'))
    .map((l) => {
      const idx = l.indexOf('=');
      return [l.slice(0, idx).trim(), l.slice(idx + 1).trim()];
    })
);
const PIN = env.PIN;
if (!PIN) {
  console.error('ERROR: PIN missing from .env');
  process.exit(1);
}

const SRC_BASE = join(__dirname, 'src');
const SOURCES = [
  { id: 'slides', label: 'Slides', file: 'slides.html' },
];

const enc = new TextEncoder();

async function deriveKey(pin, salt) {
  const baseKey = await crypto.subtle.importKey(
    'raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 200000, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

function bytesToB64(bytes) {
  return Buffer.from(bytes).toString('base64');
}

async function encryptString(plaintext, pin) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(pin, salt);
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv }, key, enc.encode(plaintext)
  );
  return {
    salt: bytesToB64(salt),
    iv: bytesToB64(iv),
    ct: bytesToB64(new Uint8Array(ciphertext)),
  };
}

const MIME = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', svg: 'image/svg+xml', webp: 'image/webp' };
function inlineImages(html, srcBase) {
  return html.replace(/(src|href)=["']([^"']+\.(?:png|jpe?g|gif|svg|webp))["']/gi, (match, attr, rel) => {
    if (/^(data:|https?:|\/\/)/i.test(rel)) return match;
    const abs = join(srcBase, rel);
    if (!existsSync(abs)) {
      console.warn(`  ! image not found, leaving as-is: ${rel}`);
      return match;
    }
    const ext = rel.split('.').pop().toLowerCase();
    const mime = MIME[ext] || 'application/octet-stream';
    const b64 = readFileSync(abs).toString('base64');
    return `${attr}="data:${mime};base64,${b64}"`;
  });
}

console.log(`Building with PIN=${'*'.repeat(PIN.length)}`);
const payloads = {};
for (const src of SOURCES) {
  const filePath = join(SRC_BASE, src.file);
  if (!existsSync(filePath)) {
    console.error(`ERROR: source not found: ${filePath}`);
    process.exit(1);
  }
  let html = readFileSync(filePath, 'utf8');
  html = inlineImages(html, SRC_BASE);
  const e = await encryptString(html, PIN);
  payloads[src.id] = { label: src.label, ...e };
  console.log(
    `  ✓ ${src.file} (${(html.length / 1024).toFixed(1)} KB → ${(e.ct.length / 1024).toFixed(1)} KB ciphertext)`
  );
}

const templatePath = join(__dirname, 'index.template.html');
let template = readFileSync(templatePath, 'utf8');
template = template.replace('/*__PAYLOADS__*/', JSON.stringify(payloads));
const outPath = join(__dirname, 'index.html');
writeFileSync(outPath, template);
console.log(`\n✓ Wrote ${outPath} (${(template.length / 1024).toFixed(1)} KB)`);
