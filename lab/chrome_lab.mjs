// One page load in headless Chromium with a HAR recording (hard-test lab).
// Usage: node chrome_lab.mjs URL HAR_PATH [--insecure]   (needs `require('playwright')`)
import { createRequire } from "node:module";
const require = createRequire(import.meta.url);
let playwright;
try { playwright = require("playwright"); }
catch { playwright = require(`${process.env.NODE_PATH || "/usr/lib/node_modules"}/playwright`); }
const [url, har, flag] = process.argv.slice(2);
const browser = await playwright.chromium.launch({ args: ["--no-sandbox", "--no-proxy-server"] });
const context = await browser.newContext({ recordHar: { path: har, content: "omit" }, ignoreHTTPSErrors: flag === "--insecure" });
const page = await context.newPage();
const t0 = Date.now();
const r = await page.goto(url, { timeout: 60000 });
console.log(JSON.stringify({ status: r.status(), wall_ms: Date.now() - t0, chrome: browser.version() }));
await context.close();
await browser.close();
