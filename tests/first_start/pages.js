// Uses the pages like a person, in the browser of the computer (Edge). Started by first_start.ps1:
//   node pages.js URL FOLDER-FOR-PICTURES no-tshark|tshark|again CAPTURE
const { chromium } = require('playwright');
const [url, folder, stage, capture] = process.argv.slice(2);
// The number written in the code of the copy under test (the capture is in its fixtures/lab-capture).
const version = /__version__ = "(.+)"/.exec(require('fs').readFileSync(require('path').join(capture, '../../../nir/__init__.py'), 'utf8'))[1];
let bad = 0;
const check = (name, ok, seen = '') => { if (!ok) bad++; console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${seen ? ' | ' + String(seen).replace(/\s+/g, ' ').slice(0, 300) : ''}`); };

(async () => {
  const browser = await chromium.launch({ channel: 'msedge' });
  const page = await (await browser.newContext({ viewport: { width: 1180, height: 900 } })).newPage();
  page.setDefaultTimeout(15000);
  page.on('pageerror', e => check('no script error', false, e.message));
  const outside = [];
  page.on('request', r => { if (!r.url().startsWith(url) && !r.url().startsWith('data:')) outside.push(r.url()); });
  const go = async path => (await page.goto(url + path)).status();
  const text = () => page.locator('body').innerText();
  const shot = name => page.screenshot({ path: `${folder}/${stage}-${name}.png`, fullPage: true });
  const upload = async () => {
    await go('/');
    const more = page.locator('summary', { hasText: 'Add another file' });
    if (await more.count()) await more.first().click();
    await page.setInputFiles('#files', capture);
    await page.fill('input[name=branch]:visible', 'lab');
    await page.fill('input[name=service]:visible', 'web');
    await page.locator('form.add button.btn').click();
    await page.waitForLoadState();
    return text();
  };

  check('first page opens', await go('/') === 200);
  check('version at the end of the page', (await text()).includes(`Version ${version}`), (await text()).trim().split('\n').pop());
  if (stage === 'no-tshark') {
    await shot('welcome');
    for (const lang of ['en', 'ar'])
      for (const path of ['/', '/examples', '/compare', '/check', '/data', '/learn'])
        check(`${path} in ${lang}`, await go(`${path}?lang=${lang}`) === 200);
    await go('/?lang=en');
    await go('/examples');
    const names = await page.locator('form.cards button').evaluateAll(all => all.map(b => b.value));
    check('14 ready examples', names.length === 14, names.length);
    for (const name of names) {
      await go('/examples');
      await page.click(`button[value="${name}"]`);
      await page.waitForLoadState();
      const answer = await page.locator('.hero .answer').first().innerText().catch(() => '');
      check(`example ${name}`, answer.length > 10 && (name !== 'slow-server' || answer.includes('3,204 ms')), answer);
    }
    const said = await upload();
    await shot('capture-without-wireshark');
    check('a capture without Wireshark: the page says what to install', /install Wireshark from/.test(said), (said.match(/.*TShark.*/) || [said])[0]);
  } else {
    if (stage === 'tshark') {
      const said = await upload();
      await shot('capture');
      check('the capture gives 1,501 ms', said.includes('1,501 ms'), said.match(/Most of the delay[^.]*\./));
    }
    await go('/data');
    check('saved data is there', /lab/.test(await text()) && /example/.test(await text()));
    if (stage === 'tshark') await shot('data');
  }
  check('no request left this computer', outside.length === 0, outside[0]);
  await browser.close();
  process.exitCode = bad ? 1 : 0;
})().catch(e => { check('the browser run finished', false, e.stack); process.exit(1); });
