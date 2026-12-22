// WCAG 2.x contrast check for the semantic color tokens in src/index.css.
// Usage: node scripts/check-contrast.mjs (from frontend/)
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const css = readFileSync(join(root, 'src', 'index.css'), 'utf8');

function block(selector) {
  const start = css.indexOf(selector);
  if (start < 0) throw new Error(`selector not found: ${selector}`);
  const open = css.indexOf('{', start);
  const close = css.indexOf('}', open);
  const body = css.slice(open + 1, close);
  const vars = {};
  for (const m of body.matchAll(/--([\w-]+):\s*([^;]+);/g)) vars[m[1]] = m[2].trim();
  return vars;
}

function hslToRgb(value) {
  const m = value.match(/^([\d.]+)\s+([\d.]+)%\s+([\d.]+)%$/);
  if (!m) throw new Error(`unsupported hsl token: ${value}`);
  const h = Number(m[1]) / 360;
  const s = Number(m[2]) / 100;
  const l = Number(m[3]) / 100;
  if (s === 0) return [l, l, l];
  const q = l < 0.5 ? l * (1 + s) : l + s - l * s;
  const p = 2 * l - q;
  const hue = (t) => {
    if (t < 0) t += 1;
    if (t > 1) t -= 1;
    if (t < 1 / 6) return p + (q - p) * 6 * t;
    if (t < 1 / 2) return q;
    if (t < 2 / 3) return p + (q - p) * (2 / 3 - t) * 6;
    return p;
  };
  return [hue(h + 1 / 3), hue(h), hue(h - 1 / 3)];
}

function luminance([r, g, b]) {
  const lin = (c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrast(fg, bg) {
  const l1 = luminance(hslToRgb(fg));
  const l2 = luminance(hslToRgb(bg));
  const [a, b] = l1 > l2 ? [l1, l2] : [l2, l1];
  return (a + 0.05) / (b + 0.05);
}

const pairs = [
  ['foreground', 'background'],
  ['foreground', 'card'],
  ['card-foreground', 'card'],
  ['popover-foreground', 'popover'],
  ['muted-foreground', 'background'],
  ['muted-foreground', 'card'],
  ['muted-foreground', 'muted'],
  ['primary-foreground', 'primary'],
  ['secondary-foreground', 'secondary'],
  ['accent-foreground', 'accent'],
  ['destructive-foreground', 'destructive'],
  ['severity-critical', 'card'],
  ['severity-high', 'card'],
  ['severity-medium', 'card'],
  ['severity-low', 'card'],
  ['severity-info', 'card'],
  ['severity-ok', 'card'],
];

const themes = {
  dark: block(':root {'),
  light: block('[data-theme="light"] {'),
};
let failed = 0;
for (const [theme, vars] of Object.entries(themes)) {
  console.log(`theme=${theme}`);
  for (const [fgName, bgName] of pairs) {
    const fg = vars[fgName] ?? themes.dark[fgName];
    const bg = vars[bgName] ?? themes.dark[bgName];
    if (!fg || !bg) throw new Error(`missing token ${fgName} or ${bgName}`);
    const ratio = contrast(fg, bg);
    const pass = ratio >= 4.5;
    if (!pass) failed += 1;
    console.log(`  ${pass ? 'PASS' : 'FAIL'} ${fgName} on ${bgName}: ${ratio.toFixed(2)}:1`);
  }
}
process.exit(failed ? 1 : 0);
