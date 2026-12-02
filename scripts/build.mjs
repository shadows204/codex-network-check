import { build } from 'esbuild';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const options = { absWorkingDir: root, bundle: true, minify: true, legalComments: 'inline' };
const [{ outputFiles: [script] }, template, css] = await Promise.all([
  build({ ...options, entryPoints: ['ui/panel.mjs'], platform: 'browser', format: 'iife', write: false }),
  readFile(new URL('../ui/panel.html', import.meta.url), 'utf8'),
  readFile(new URL('../ui/panel.css', import.meta.url), 'utf8')
]);
await mkdir(new URL('../dist/', import.meta.url), { recursive: true });
await writeFile(new URL('../dist/panel.html', import.meta.url),
  template.replace('<!--STYLE-->', () => '<style>' + css + '</style>')
    .replace('<!--SCRIPT-->', () => '<script>' + script.text.replace(/<\/script/gi, '<\\/script') + '</script>'));
await build({ ...options, entryPoints: ['src/server.mjs'], outfile: 'dist/server.cjs',
  platform: 'node', format: 'cjs', target: 'node22', minify: false, legalComments: 'eof' });

