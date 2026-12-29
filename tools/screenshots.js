// Started by tools/screenshots.py: node screenshots.js FOLDER URL-WITH-DATA URL-OF-AN-EMPTY-VIEWER
const { chromium } = require('playwright');
const [folder, url, empty] = process.argv.slice(2);

(async () => {
  const browser = await chromium.launch();
  const open = async (lang, colorScheme = 'light', width = 1180) => {
    const page = await (await browser.newContext({ viewport: { width, height: 800 }, deviceScaleFactor: 1.5, colorScheme })).newPage();
    page.on('pageerror', e => { console.error(e.message); process.exitCode = 1; });
    await page.goto(`${url}/?lang=${lang}`);
    return page;
  };
  const shoot = async (page, name, tallest = 1250) => {
    await page.waitForTimeout(300);
    const box = await page.locator('main').first().boundingBox();
    await page.screenshot({ path: `${folder}/${name}.png`, fullPage: true,
      clip: { x: 0, y: 0, width: page.viewportSize().width, height: Math.min(tallest, Math.ceil(box.y + box.height + 24)) } });
    console.log(name);
  };
  const example = async (page, name) => { await page.goto(`${url}/examples`); await page.click(`button[value="${name}"]`); await page.waitForLoadState(); };

  let first = await open('en');
  await first.goto(`${empty}/?lang=en`);
  await shoot(first, 'welcome');
  await first.click('text=Try the example incident');
  await first.waitForLoadState();
  await shoot(first, 'gui-simple');
  const incident = first.url();
  await first.click('text=More details');
  await first.waitForLoadState();
  await first.screenshot({ path: `${folder}/gui-details.png`, clip: { x: 0, y: 0, width: 1180, height: 1300 }, fullPage: true });

  for (const lang of ['en', 'ar']) {
    const end = lang === 'ar' ? '-ar' : '';
    const page = await open(lang);
    await page.goto(`${url}/examples`);
    await shoot(page, 'examples' + end);
    await example(page, 'wrong-name');
    await shoot(page, 'broken' + end);
    await example(page, 'slow-server');
    if (lang === 'ar') await shoot(page, 'gui-arabic');
    await page.goto(`${url}/data`);
    await shoot(page, 'data' + end);
    await page.goto(`${url}/compare`);
    await page.locator('select').nth(0).selectOption({ label: '2026-12-08 · cairo / web' });
    await page.locator('select').nth(1).selectOption({ label: '2026-12-09 · cairo / web' });
    await page.locator('main button').first().click();
    await page.waitForLoadState();
    await shoot(page, 'compare' + end);
    await page.goto(`${url}/check`);
    await page.locator('main button').first().click();
    await page.waitForLoadState();
    await shoot(page, 'check' + end);
  }
  const dark = await open('en', 'dark');
  await dark.goto(incident);
  await shoot(dark, 'journey-dark');
  await browser.close();
})();
