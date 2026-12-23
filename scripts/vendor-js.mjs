// Copies the pinned JS libraries from node_modules into tracker/static/vendor/
// (npm run vendor). The versions are pinned exactly in package.json.
import { copyFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(root, 'tracker', 'static', 'vendor');
mkdirSync(out, { recursive: true });
for (const [from, to] of [
  ['node_modules/htmx.org/dist/htmx.min.js', 'htmx.min.js'],
  ['node_modules/alpinejs/dist/cdn.min.js', 'alpine.min.js'],
]) {
  copyFileSync(join(root, from), join(out, to));
  console.log('vendored', to);
}
