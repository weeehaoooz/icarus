#!/usr/bin/env node
// Talos drift guard for templates: flags native form controls that bypass Talos UI.
//
// Fails on <button>, <input>, <textarea> and <select> in src/app/**/*.html unless the element
// carries a Talos directive (talosButton, talosButtonGroupItem, talosDropdownItem, talosInput,
// talosCheckbox, talosRadio, talosChipInput) or the line before it has a
// `<!-- talos-allow: <reason> -->` comment.
//
// Usage: node scripts/check-talos-templates.mjs [--list]
//   --list  print every finding even when it would pass (for audits)
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', 'src', 'app');
const TALOS = /\btalos(Button|ButtonGroupItem|DropdownItem|Input|Checkbox|Radio|ChipInput)\b/;
const ALLOW = /<!--\s*talos-allow:\s*\S[^>]*-->\s*$/;
const TAG = /<(button|input|textarea|select)\b([^>]*)>/gs;

const args = process.argv.slice(2);
if (args.some(a => a === '-h' || a === '--help')) {
  console.log('Usage: node scripts/check-talos-templates.mjs [--list]');
  process.exit(0);
}

const files = [];
(function walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p);
    else if (e.name.endsWith('.html')) files.push(p);
  }
})(ROOT);

const findings = [];
for (const file of files) {
  const src = fs.readFileSync(file, 'utf8');
  for (const m of src.matchAll(TAG)) {
    if (TALOS.test(m[2])) continue;
    if (m[1] === 'input' && /type="hidden"/.test(m[2])) continue;
    const before = src.slice(0, m.index);
    const line = before.split('\n').length;
    const prevLine = before.split('\n').slice(-2, -1)[0] ?? '';
    const allowed = ALLOW.test(prevLine) || ALLOW.test(before.split('\n').slice(-1)[0]);
    findings.push({ file: path.relative(process.cwd(), file), line, tag: m[1], allowed });
  }
}

const bad = findings.filter(f => !f.allowed);
for (const f of args.includes('--list') ? findings : bad) {
  console.log(`${f.file}:${f.line}  <${f.tag}> without a Talos directive${f.allowed ? ' (allowed)' : ''}`);
}
console.log(`talos templates: ${bad.length} violation(s), ${findings.length - bad.length} allowed`);
process.exit(bad.length ? 1 : 0);
