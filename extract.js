import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const root = process.cwd();
const part1 = path.join(root, 'sigmax-assets-part1.zip');
const part2 = path.join(root, 'sigmax-assets-part2.zip');
const out = path.join(root, 'assets');
const tmp = path.join(root, '.asset-parts');

fs.mkdirSync(out, { recursive: true });
fs.mkdirSync(tmp, { recursive: true });
for (const archive of [part1, part2]) {
  if (fs.existsSync(archive)) execFileSync('unzip', ['-oq', archive, '-d', tmp], { stdio: 'inherit' });
}

const partsDir = path.join(tmp, 'assets', '__parts__');
const chunks = (fs.existsSync(partsDir) ? fs.readdirSync(partsDir) : [])
  .filter((name) => /^wwise_audiores\.part\d+$/.test(name))
  .sort();
if (chunks.length) {
  const target = path.join(out, 'gameassetbundles', 'wwise_audiores.pJldzS~2FrnrHXK8v5qkgxPoY2f~2F0~3D');
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const fd = fs.openSync(target, 'w');
  try {
    for (const name of chunks) fs.writeSync(fd, fs.readFileSync(path.join(partsDir, name)));
  } finally { fs.closeSync(fd); }
}

// Copy the regular assets and metadata from the extracted payload.
function copyTree(src, dst) {
  if (!fs.existsSync(src)) return;
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const a = path.join(src, entry.name), b = path.join(dst, entry.name);
    if (entry.isDirectory()) { fs.mkdirSync(b, { recursive: true }); copyTree(a, b); }
    else if (!/^wwise_audiores\.part\d+$/.test(entry.name)) { fs.mkdirSync(path.dirname(b), { recursive: true }); fs.copyFileSync(a, b); }
  }
}
copyTree(path.join(tmp, 'assets'), out);
console.log(`[assets] extracted ${chunks.length} wwise chunks and regular assets into ${out}`);
