// U2 contrast gate: checks the semantic text pairs in src/index.css against
// WCAG AA (4.5:1 normal text, 3:1 large text). Run: node scripts/check-contrast.mjs
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const cssPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../src/index.css');
const css = readFileSync(cssPath, 'utf8');

function block(selector) {
  const start = css.indexOf(selector);
  if (start < 0) throw new Error(`missing block ${selector}`);
  const open = css.indexOf('{', start);
  let depth = 0;
  for (let i = open; i < css.length; i++) {
    if (css[i] === '{') depth++;
    if (css[i] === '}') {
      depth--;
      if (depth === 0) return css.slice(open + 1, i);
    }
  }
  throw new Error(`unterminated block ${selector}`);
}

function vars(source) {
  const out = {};
  for (const m of source.matchAll(/--([a-z0-9-]+):\s*([^;]+);/g)) out[m[1]] = m[2].trim();
  return out;
}

function hslToRgb(hsl) {
  const m = hsl.match(/^([\d.]+)\s+([\d.]+)%\s+([\d.]+)%$/);
  if (!m) throw new Error(`not hsl: ${hsl}`);
  const h = Number(m[1]) / 360;
  const s = Number(m[2]) / 100;
  const l = Number(m[3]) / 100;
  const q = l < 0.5 ? l * (1 + s) : l + s - l * s;
  const p = 2 * l - q;
  const f = (t) => {
    if (t < 0) t += 1;
    if (t > 1) t -= 1;
    if (t < 1 / 6) return p + (q - p) * 6 * t;
    if (t < 1 / 2) return q;
    if (t < 2 / 3) return p + (q - p) * (2 / 3 - t) * 6;
    return p;
  };
  return [f(h + 1 / 3), f(h), f(h - 1 / 3)].map((v) => Math.round(v * 255));
}

function luminance(rgb) {
  const c = rgb.map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}

function contrast(a, b) {
  const la = luminance(a);
  const lb = luminance(b);
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
}

function blend(fg, bg, alpha) {
  return fg.map((v, i) => Math.round(v * alpha + bg[i] * (1 - alpha)));
}

const themes = {
  dark: vars(block(':root {')),
  light: vars(block('[data-theme="light"] {')),
};

const failures = [];
const rows = [];
for (const [theme, v] of Object.entries(themes)) {
  const bg = hslToRgb(v.background);
  const card = hslToRgb(v.card);
  const pairs = [
    ['foreground/background', hslToRgb(v.foreground), bg, 4.5],
    ['foreground/card', hslToRgb(v.foreground), card, 4.5],
    ['muted-foreground/background', hslToRgb(v['muted-foreground']), bg, 4.5],
    ['muted-foreground/card', hslToRgb(v['muted-foreground']), card, 4.5],
    ['primary-foreground/primary', hslToRgb(v['primary-foreground']), hslToRgb(v.primary), 4.5],
    ['destructive/background', hslToRgb(v.destructive), bg, 4.5],
    ['destructive/card', hslToRgb(v.destructive), card, 4.5],
  ];
  for (const key of ['critical', 'high', 'medium', 'low', 'info', 'ok']) {
    const fg = hslToRgb(v[`severity-${key}`]);
    // Badge text sits on a 14% tint of the same colour over the card.
    pairs.push([`severity-${key}/card`, fg, card, 4.5]);
    pairs.push([`severity-${key} badge`, fg, blend(fg, card, 0.14), 4.5]);
  }
  for (const [name, fg, back, min] of pairs) {
    const ratio = contrast(fg, back);
    rows.push({ theme, name, ratio: Number(ratio.toFixed(2)), min });
    if (ratio < min) failures.push(`${theme} ${name}: ${ratio.toFixed(2)} < ${min}`);
  }
}

for (const row of rows) {
  console.log(`${row.theme.padEnd(5)} ${row.name.padEnd(32)} ${row.ratio.toFixed(2)}:1 (min ${row.min})`);
}
if (failures.length) {
  console.error(`FAIL (${failures.length}):\n${failures.join('\n')}`);
  process.exit(1);
}
console.log(`PASS: ${rows.length} pairs meet WCAG AA`);
