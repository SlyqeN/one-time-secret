const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const { JSDOM } = require('jsdom');
const jsQR = require('jsqr');
const context = { window: {} };
vm.runInNewContext(fs.readFileSync('internal/server/web/qr.js', 'utf8'), context);

// Rasterize the generator's rect-only SVG, then read it with an independent decoder.
// Extra white margin deliberately isolates encoding errors from quiet-zone issues.
function decode(text) {
  const svg = context.window.renderQRCodeSVG(text, 480);
  const doc = new JSDOM(svg, { contentType: 'image/svg+xml' }).window.document;
  const box = doc.documentElement.getAttribute('viewBox').split(' ').map(Number);
  const scale = 480 / box[2], width = 520, margin = 20;
  const pixels = new Uint8ClampedArray(width * width * 4).fill(255);
  for (const rect of doc.querySelectorAll('rect')) {
    if (['#ffffff', '#fff'].includes(rect.getAttribute('fill'))) continue;
    const x = Number(rect.getAttribute('x') || 0), y = Number(rect.getAttribute('y') || 0);
    const w = Number(rect.getAttribute('width')), h = Number(rect.getAttribute('height'));
    for (let row = Math.round(y * scale) + margin; row < Math.round((y + h) * scale) + margin; row++) {
      for (let col = Math.round(x * scale) + margin; col < Math.round((x + w) * scale) + margin; col++) {
        const offset = (row * width + col) * 4;
        pixels[offset] = pixels[offset + 1] = pixels[offset + 2] = 0;
      }
    }
  }
  return jsQR(pixels, width, width)?.data;
}

test('SVG includes a four-module white quiet zone', () => {
  const doc = new JSDOM(context.window.renderQRCodeSVG('test', 220), { contentType: 'image/svg+xml' }).window.document;
  const dark = [...doc.querySelectorAll('rect')].filter(r => !['#fff', '#ffffff'].includes(r.getAttribute('fill')));
  const cell = Number(dark[0].getAttribute('width'));
  assert.ok(Math.min(...dark.map(r => Number(r.getAttribute('x')))) >= 4 * cell);
  assert.ok(Math.min(...dark.map(r => Number(r.getAttribute('y')))) >= 4 * cell);
});

test('QR decodes to the complete local secret URL including the key', () => {
  const url = 'http://localhost:8888/#/secret/abc123#' + 'a'.repeat(43);
  assert.equal(decode(url), url);
});

test('long URLs decode when QR version information is required', () => {
  const url = 'https://' + 'subdomain'.repeat(14) + '.example.test/#/secret/abc123#' + 'b'.repeat(43);
  assert.equal(decode(url), url);
});
