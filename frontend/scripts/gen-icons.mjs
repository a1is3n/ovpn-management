/**
 * One-time script: converts public/icons/*.svg → public/icons/*.png
 * Run with: node scripts/gen-icons.mjs
 */
import sharp from 'sharp';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const publicDir = join(__dirname, '..', 'public');

const icons = [
  ['icons/icon-192.svg', 'icons/icon-192.png', 192],
  ['icons/icon-512.svg', 'icons/icon-512.png', 512],
];

for (let i = 0; i < icons.length; i++) {
  const svg  = icons[i][0];
  const png  = icons[i][1];
  const size = icons[i][2];
  const svgBuf = readFileSync(join(publicDir, svg));
  await sharp(svgBuf)
    .resize(size, size)
    .png({ compressionLevel: 9 })
    .toFile(join(publicDir, png));
  console.log('✓  ' + png + '  (' + size + 'x' + size + ')');
}
