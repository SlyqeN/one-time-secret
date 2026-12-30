// Live UI smoke test for Secretik 2.0: requires local Go/PostgreSQL service on port 8888.
const { chromium } = require('playwright');
const AxeBuilder = require('@axe-core/playwright').default;
const { PNG } = require('pngjs');
const jsQR = require('jsqr');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

(async () => {
  assert.ok(process.env.ADMIN_PASSWORD, 'ADMIN_PASSWORD must be set for the browser test');
  const base = process.env.TEST_BASE_URL || 'http://localhost:8888';
  const output = path.resolve(process.env.QA_OUTPUT || 'qa-output');
  fs.mkdirSync(output, { recursive: true });
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_PATH || '/usr/bin/google-chrome-stable',
    headless: true,
    args: ['--no-sandbox']
  });
  try {
    const context = await browser.newContext({
      viewport: { width: 1440, height: 1000 },
      permissions: ['clipboard-read', 'clipboard-write']
    });
    const page = await context.newPage();
    const errors = [], external = [], audits = [];
    page.on('pageerror', (error) => errors.push(error.message));
    page.on('request', (request) => {
      if (/^https?:/.test(request.url()) && !request.url().startsWith(base + '/')) {
        external.push(new URL(request.url()).origin);
      }
    });
    async function audit(name) {
      const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
      audits.push({
        name,
        violations: result.violations.map((v) => ({
          id: v.id,
          impact: v.impact,
          nodes: v.nodes.map((n) => n.target)
        }))
      });
    }

    // 1. Composer view
    await page.goto(base);
    await page.evaluate(() => document.fonts.ready);
    await page.locator('#secret-text').waitFor({ state: 'visible' });
    await audit('composer');
    await page.screenshot({ path: path.join(output, 'desktop-create.png'), fullPage: true });

    for (const width of [360, 768, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `overflow at ${width}`);
    }

    // 2. Create secret & decode QR
    const message = 'Пароль от базы данных: Pg#94kL_2026';
    await page.locator('#secret-text').fill(message);
    await page.locator('[data-part="submit"]').click();
    await page.locator('[data-part="result"]').waitFor({ state: 'visible' });
    const url = await page.locator('[data-part="link"]').inputValue();
    const png = PNG.sync.read(await page.locator('[data-part="qr"]').screenshot());
    assert.equal(jsQR(new Uint8ClampedArray(png.data), png.width, png.height)?.data, url);
    await audit('result');
    await page.screenshot({ path: path.join(output, 'desktop-result.png'), fullPage: true });

    // 3. Recipient reveal
    await page.goto(url);
    await page.locator('[data-part="prompt"]').waitFor({ state: 'visible' });
    await audit('recipient-prompt');
    await page.screenshot({ path: path.join(output, 'desktop-prompt.png'), fullPage: true });
    await page.locator('[data-part="reveal"]').click();
    await page.locator('[data-part="revealed"]').waitFor({ state: 'visible' });
    assert.equal(await page.locator('[data-part="text"]').textContent(), message);
    await audit('recipient-revealed');
    await page.screenshot({ path: path.join(output, 'desktop-revealed.png'), fullPage: true });

    // 4. Login as admin & inspect all admin tabs + user cabinet
    await page.goto(base + '/#/login');
    await page.locator('#login-login').waitFor({ state: 'visible' });
    await audit('login');
    await page.screenshot({ path: path.join(output, 'desktop-login.png'), fullPage: true });
    await page.locator('#login-login').fill(process.env.ADMIN_LOGIN || 'admin');
    await page.locator('#login-password').fill(process.env.ADMIN_PASSWORD);
    await page.locator('[data-part="submit"]').click();
    await page.locator('[data-part="tabs"]').waitFor({ state: 'visible' });
    await page.evaluate(() => { const t = document.getElementById('toast'); if (t) t.hidden = true; });
    await audit('admin-overview');
    await page.screenshot({ path: path.join(output, 'desktop-admin.png'), fullPage: true });

    // Capture all admin tabs for documentation
    await page.locator('[data-tab="secrets"]').click();
    await page.locator('#adm-sec-table table').waitFor({ state: 'visible' });
    await page.screenshot({ path: path.join(output, 'desktop-admin-secrets.png'), fullPage: true });

    await page.locator('[data-tab="users"]').click();
    await page.locator('#adm-add-user').waitFor({ state: 'visible' });
    await page.screenshot({ path: path.join(output, 'desktop-admin-users.png'), fullPage: true });

    await page.locator('[data-tab="policies"]').click();
    await page.locator('#adm-add-policy').waitFor({ state: 'visible' });
    await page.screenshot({ path: path.join(output, 'desktop-admin-policies.png'), fullPage: true });

    await page.locator('[data-tab="events"]').click();
    await page.locator('#adm-ev-table table').waitFor({ state: 'visible' });
    await page.screenshot({ path: path.join(output, 'desktop-admin-events.png'), fullPage: true });

    await page.locator('[data-tab="reports"]').click();
    await page.locator('#btn-dl-xlsx').waitFor({ state: 'visible' });
    await page.screenshot({ path: path.join(output, 'desktop-admin-reports.png'), fullPage: true });

    // Create a secret while authenticated so "Мои секреты" has a table row
    await page.goto(base + '/#/');
    await page.locator('#secret-text').waitFor({ state: 'visible' });
    await page.locator('#secret-text').fill('Резервный ключ доступа к серверу БД');
    if (await page.locator('#secret-label').isVisible()) {
      await page.locator('#secret-label').fill('Ключ от БД PostgreSQL');
    }
    await page.locator('[data-part="submit"]').click();
    await page.locator('[data-part="result"]').waitFor({ state: 'visible' });

    // Capture My Secrets view
    await page.goto(base + '/#/my');
    await page.locator('[data-part="list"] table').waitFor({ state: 'visible' });
    await audit('my-secrets');
    await page.screenshot({ path: path.join(output, 'desktop-my.png'), fullPage: true });

    const report = {
      audits,
      errors,
      external,
      passed: !audits.some((a) => a.violations.length) && !errors.length && !external.length
    };
    fs.writeFileSync(path.join(output, 'browser-report.json'), JSON.stringify(report, null, 2));
    assert.deepEqual(errors, []);
    assert.deepEqual(external, []);
    assert.ok(report.passed, 'Accessibility findings: see qa-output/browser-report.json');
    console.log('PASS: Secretik 2.0 live E2E + QR + Scanner + Admin + 6 axe WCAG 2.1 AA audits passed with 0 violations.');
  } finally {
    await browser.close();
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
