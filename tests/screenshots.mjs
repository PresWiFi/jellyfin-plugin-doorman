// README screenshots. Run against a server that e2e.py has set up (provider "mock"), mock IdP on :9000.
//   NODE_PATH=<playwright-core dir> CHROME=<chrome> OUT=docs/screenshots node tests/screenshots.mjs
import { createRequire } from 'module';
const require = createRequire(import.meta.url);
const { chromium } = require('playwright-core');
const JF = process.env.JF || 'http://127.0.0.1:8096';
const IDP = process.env.IDP || 'http://127.0.0.1:9000';
const OUT = process.env.OUT || '.';
const PLUGIN = '5b1c3f0e-6d2a-4c8e-9f47-2a7d0e9b81c4';
await fetch(IDP + '/mock/next-user', { method: 'POST', body: JSON.stringify({ sub: 'u-alice', preferred_username: 'alice', email: 'alice@example.com', groups: ['jellyfin-users'] }) });

const browser = await chromium.launch({ executablePath: process.env.CHROME, args: ['--no-sandbox'] });
try {
  // admin: label the provider like a real setup and add a disclaimer
  const actx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const ap = await actx.newPage();
  await ap.goto(JF + '/web/index.html#/login');
  await ap.locator('.btnManual').click({ timeout: 20000 }).catch(() => {});
  await ap.fill('#txtManualName', 'admin');
  await ap.fill('#txtManualPassword', 'adminpw');
  await ap.click('.manualLoginForm .button-submit');
  await ap.waitForURL(/#\/home/, { timeout: 20000 });
  await ap.evaluate(async (id) => {
    const c = await ApiClient.getPluginConfiguration(id);
    c.Providers[0].DisplayName = 'Authentik';
    c.HidePasswordLogin = false;
    await ApiClient.updatePluginConfiguration(id, c);
    const b = await ApiClient.getNamedConfiguration('branding');
    b.LoginDisclaimer = 'Sign in with your family account.';
    await ApiClient.updateNamedConfiguration('branding', b);
  }, PLUGIN);
  await ap.goto(JF + '/web/index.html#/configurationpage?name=Doorman');
  await ap.waitForSelector('#dmProviderSelect option', { state: 'attached', timeout: 20000 });
  await ap.waitForTimeout(1500);
  await ap.screenshot({ path: OUT + '/admin.png' });

  // login page
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await ctx.newPage();
  await page.goto(JF + '/web/index.html#/login');
  await page.locator('.loginDisclaimer button.doorman-button').first().waitFor({ timeout: 20000 });
  await page.waitForTimeout(1000);
  await page.screenshot({ path: OUT + '/login.png' });

  // device page (phone size)
  const m = await browser.newContext({ viewport: { width: 400, height: 720 }, deviceScaleFactor: 2 });
  const p3 = await m.newPage();
  await p3.goto(JF + '/Doorman/Device');
  await p3.click('text=Sign in with Authentik');
  await p3.waitForSelector('#code', { timeout: 15000 });
  await p3.fill('#code', '482913');
  await p3.screenshot({ path: OUT + '/device.png' });

  // app password page, after creating one
  const p2 = await m.newPage();
  await p2.goto(JF + '/Doorman/Passwords');
  await p2.waitForSelector('#label', { timeout: 15000 });
  await p2.fill('#label', 'Living room Infuse');
  await p2.click('#make');
  await p2.waitForSelector('#created:not(.hidden)', { timeout: 10000 });
  await p2.screenshot({ path: OUT + '/passwords.png' });
} finally {
  await browser.close();
}
console.log('screenshots written to', OUT);
