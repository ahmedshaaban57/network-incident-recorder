// Load one page in headless Firefox or Chromium and save its HAR (lab/browser_h2_h3.sh).
//   node browser_page.mjs firefox|chromium h2|h3 URL HAR_PATH LAB_DIR
// Firefox is the real release build (FIREFOX=path, GECKODRIVER=path); its own network panel exports
// the HAR. Chromium is driven by Playwright.
import { createRequire } from 'node:module';
import { execFileSync, spawn } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const [browser, proto, url, har, lab] = process.argv.slice(2);
const { hostname, port } = new URL(url);
const wait = ms => new Promise(r => setTimeout(r, ms));

async function chromium() {
  const require = createRequire(import.meta.url);
  let pw;
  try { pw = require('playwright'); } catch { pw = require(`${process.env.NODE_PATH || '/usr/lib/node_modules'}/playwright`); }
  // QUIC accepts a private certificate only through the hash of its public key
  const der = execFileSync('sh', ['-c', `openssl x509 -in ${lab}/lab.crt -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`]);
  const args = ['--no-sandbox', '--no-proxy-server', `--ignore-certificate-errors-spki-list=${der.toString().trim()}`];
  if (proto === 'h3') args.push('--enable-quic', `--origin-to-force-quic-on=${hostname}:${port}`);
  const b = await pw.chromium.launch({ args });
  const context = await b.newContext({ recordHar: { path: har, content: 'omit' } });
  const page = await context.newPage();
  await page.goto(url);
  await page.waitForFunction(() => document.title === 'done');
  await context.close();
  await b.close();
}

async function firefox() {
  const bin = process.env.FIREFOX;
  mkdirSync(join(dirname(bin), 'distribution'), { recursive: true });
  writeFileSync(join(dirname(bin), 'distribution', 'policies.json'),
    JSON.stringify({ policies: { Certificates: { Install: [join(lab, 'ca.crt')] } } }));
  const profile = mkdtempSync(join(lab, 'ff-'));
  const out = join(profile, 'har');
  mkdirSync(out);
  const prefs = {
    'devtools.toolbox.selectedTool': 'netmonitor', 'devtools.netmonitor.har.enableAutoExportToFile': true,
    'devtools.netmonitor.har.defaultLogDir': out, 'devtools.netmonitor.har.defaultFileName': 'page',
    'devtools.netmonitor.har.includeResponseBodies': false, 'devtools.netmonitor.persistlog': true,
    'network.trr.mode': 5, 'network.proxy.type': 0, 'network.captive-portal-service.enabled': false,
    'network.connectivity-service.enabled': false, 'app.update.enabled': false, 'browser.shell.checkDefaultBrowser': false,
    'datareporting.policy.dataSubmissionEnabled': false, 'browser.aboutwelcome.enabled': false,
    'browser.startup.homepage': 'about:blank', 'browser.safebrowsing.malware.enabled': false,
    'network.http.http3.enable': proto === 'h3', 'network.http.http3.disable_when_third_party_roots_found': false,
  };
  if (proto === 'h3') prefs['network.http.http3.alt-svc-mapping-for-testing'] = `${hostname};h3=:${port}`;
  const driver = spawn(process.env.GECKODRIVER || join(dirname(bin), 'geckodriver'), ['--port', '4455'], { stdio: 'ignore', env: { ...process.env, HOME: profile } });
  const call = async (path, body) => (await fetch('http://127.0.0.1:4455' + path, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })).json();
  await wait(1000);
  try {
    const s = await call('/session', { capabilities: { alwaysMatch: { 'moz:firefoxOptions': { binary: bin, args: ['-headless', '-devtools'], prefs } } } });
    if (!s.value.sessionId) throw new Error(JSON.stringify(s.value).slice(0, 500));
    await wait(5000);   // the network panel must be open before the page loads, or it records nothing
    await call(`/session/${s.value.sessionId}/url`, { url });
    let file;
    for (let i = 0; i < 40 && !file; i++) { await wait(500); file = readdirSync(out).find(f => f.endsWith('.har')); }
    await wait(1500);
    await fetch(`http://127.0.0.1:4455/session/${s.value.sessionId}`, { method: 'DELETE' });
    if (!file) throw new Error('Firefox exported no HAR');
    copyFileSync(join(out, file), har);
  } finally { driver.kill(); }
}

await (browser === 'firefox' ? firefox() : chromium());
console.log(`ok ${browser} ${proto}`);
process.exit(0);
