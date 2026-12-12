// Browser test for the parts the HTTP e2e can't see: login page button, web sign-in completion,
// app password page, admin config page. Run after e2e.py against the same server.
//   NODE_PATH=<dir with playwright-core> CHROME=<chrome binary> node tests/browser.mjs
import { createRequire } from 'module';
const require = createRequire(import.meta.url);
const { chromium } = require('playwright-core');

const JF = process.env.JF || 'http://127.0.0.1:8096';
const IDP = process.env.IDP || 'http://127.0.0.1:9000';
const SHOTS = process.env.SHOTS || require('os').tmpdir();
let failed = 0;
const check = (name, ok, detail = '') => { console.log((ok ? 'PASS ' : 'FAIL ') + name + (ok ? '' : '  -> ' + detail)); if (!ok) failed++; };

const setUser = (u) => fetch(IDP + '/mock/next-user', { method: 'POST', body: JSON.stringify(u) });

const browser = await chromium.launch({ executablePath: process.env.CHROME, args: ['--no-sandbox'] });
try {
  // 1. login page button -> SSO -> signed in to the web client
  await setUser({ sub: 'u-alice', preferred_username: 'alice', email: 'alice@example.com', groups: ['jellyfin-users'] });
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(JF + '/web/index.html#/login');
  const btn = page.locator('.loginDisclaimer button.doorman-button');
  await btn.first().waitFor({ timeout: 20000 }).catch(() => {});
  check('login page shows Doorman button', await btn.count() > 0);
  await page.screenshot({ path: SHOTS + '/1-login.png' });
  if (await btn.count() > 0) {
    await btn.first().click();
    await page.waitForURL(/\/web\/(index\.html)?#\/home/, { timeout: 30000 }).catch(() => {});
    await page.waitForTimeout(2000);
    const creds = await page.evaluate(() => JSON.parse(localStorage.getItem('jellyfin_credentials') || 'null'));
    const server = creds && creds.Servers && creds.Servers.find(s => s.AccessToken);
    check('web client holds Doorman session', !!server, JSON.stringify(creds));
    check('web client landed on home', /#\/home/.test(page.url()), page.url());
    await page.screenshot({ path: SHOTS + '/2-home.png' });
    // reload: session persists
    await page.reload();
    await page.waitForTimeout(3000);
    check('session survives reload', /#\/home/.test(page.url()), page.url());
  }

  // 2. app password page
  const p2 = await ctx.newPage();
  await p2.goto(JF + '/Doorman/Passwords');
  await p2.click('text=Sign in with Mock IdP');
  await p2.waitForSelector('#label', { timeout: 15000 });
  await p2.fill('#label', 'Bedroom Infuse');
  await p2.click('#make');
  await p2.waitForSelector('#created:not(.hidden)', { timeout: 10000 }).catch(() => {});
  const pw = (await p2.textContent('#newpass') || '').trim();
  check('app password page shows new password', /^[a-z2-9]{4}(-[a-z2-9]{4}){3}$/.test(pw), pw);
  await p2.screenshot({ path: SHOTS + '/3-passwords.png' });
  await p2.click('#done');
  check('password listed', (await p2.locator('#list li').count()) >= 1);

  // 3. device page
  const p3 = await ctx.newPage();
  await p3.goto(JF + '/Doorman/Device?code=123456');
  await p3.waitForSelector('#code', { timeout: 15000 }).catch(() => {});
  check('device page pre-fills code', (await p3.inputValue('#code').catch(() => '')) === '123456');
  await p3.click('#go');
  await p3.waitForSelector('.msg.err', { timeout: 10000 }).catch(() => {});
  check('unknown code shows error', /expired|wasn't found/.test(await p3.textContent('#msg') || ''));
  await p3.screenshot({ path: SHOTS + '/4-device.png' });

  // 4. admin config page in the 12.x dashboard
  const actx = await browser.newContext();
  const ap = await actx.newPage();
  await ap.goto(JF + '/web/index.html#/login');
  await ap.locator('.btnManual').click({ timeout: 20000 }).catch(() => {});
  await ap.fill('#txtManualName', 'admin');
  await ap.fill('#txtManualPassword', 'adminpw');
  await ap.click('.manualLoginForm .button-submit');
  await ap.waitForURL(/#\/home/, { timeout: 20000 }).catch(() => {});
  await ap.goto(JF + '/web/index.html#/configurationpage?name=Doorman');
  await ap.waitForSelector('#dmProviderSelect option', { timeout: 20000 }).catch(() => {});
  const opts = await ap.locator('#dmProviderSelect option').allTextContents().catch(() => []);
  check('admin page loads providers', opts.some(o => o.includes('Mock IdP')), JSON.stringify(opts));
  const cb = await ap.textContent('#dmCallback').catch(() => '');
  check('admin page shows redirect URI', /\/Doorman\/Callback\/\{id\}$/.test(cb || ''), cb);
  const links = await ap.locator('#dmLinks tr').count().catch(() => 0);
  check('admin page lists linked accounts', links >= 3, String(links));
  await ap.screenshot({ path: SHOTS + '/5-admin.png', fullPage: true });
  // save round-trip
  await ap.fill('#pDisplayName', 'Mock IdP');
  await ap.click('#DoormanForm .button-submit');
  await ap.waitForTimeout(1500);
  const r = await ap.evaluate(async () => (await ApiClient.getPluginConfiguration('5b1c3f0e-6d2a-4c8e-9f47-2a7d0e9b81c4')).Providers[0].LibraryMappings.length);
  check('admin save keeps library mappings', r === 1, String(r));
} finally {
  await browser.close();
}
console.log(failed ? `\n${failed} failed` : '\nall browser checks passed');
process.exit(failed ? 1 : 0);
