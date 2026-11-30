// Usage: node encrypt.mjs <report.html> <password> [index.html]
// Encrypts the plain report (PBKDF2-SHA256 200000 it. + AES-256-GCM) and writes it
// into the ENCRYPTED_REPORT constant of the login page index.html.
import { readFileSync, writeFileSync } from 'node:fs';
import { webcrypto as crypto } from 'node:crypto';

const [src, password, target = 'index.html'] = process.argv.slice(2);
if (!src || !password) { console.error('node encrypt.mjs <report.html> <password> [index.html]'); process.exit(1); }

const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const km = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 200000, hash: 'SHA-256' },
  km, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(readFileSync(src, 'utf8'))));
const out = new Uint8Array(16 + 12 + ct.length);
out.set(salt, 0); out.set(iv, 16); out.set(ct, 28);
const b64 = Buffer.from(out).toString('base64');

const page = readFileSync(target, 'utf8');
const re = /const ENCRYPTED_REPORT = "[^"]*";/;
if (!re.test(page)) { console.error('ENCRYPTED_REPORT not found in ' + target); process.exit(1); }
writeFileSync(target, page.replace(re, () => `const ENCRYPTED_REPORT = "${b64}";`));
console.log('OK:', target, 'updated');
