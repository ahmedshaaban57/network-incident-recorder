// Records a real Chrome HAR with Playwright's recordHar, for the browser lab.
// Usage (inside the lab namespace): node chrome_har.mjs OUT_DIR CHROME_PATH
import { createRequire } from "node:module";
import { writeFileSync } from "node:fs";
const require = createRequire(new URL("../tools/browser/package.json", import.meta.url));
const { chromium } = require("playwright-core");
const [out, exe] = process.argv.slice(2);
const steps = [
  ["chrome-001", "http://slow-dns-chrome.lab.test:8080/delay/0"],
  ["chrome-002", "http://app-chrome.lab.test:8080/delay/1500"],
  ["chrome-003", "http://drop-first-chrome.lab.test:8080/delay/0"],
  ["chrome-004", "http://reuse-chrome.lab.test:8080/delay/100"],
  ["chrome-005", "http://reuse-chrome.lab.test:8080/delay/100"],
];
const browser = await chromium.launch({ executablePath: exe, args: ["--no-sandbox"] });
const context = await browser.newContext({ recordHar: { path: `${out}/chrome.har`, content: "omit" } });
const page = await context.newPage();
const log = [];
for (const [id, url] of steps) {
  await page.setExtraHTTPHeaders({ "X-Request-ID": id });
  const t = Date.now() / 1000;
  const r = await page.goto(url);
  log.push({ request_id: id, url, started_at: t, status: r.status() });
  console.log(id, url, r.status(), (Date.now() / 1000 - t).toFixed(3) + "s");
}
await context.close();
await browser.close();
writeFileSync(`${out}/chrome-steps.json`, JSON.stringify({ chrome: browser.version(), steps: log }, null, 1));
