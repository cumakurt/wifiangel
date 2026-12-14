// Local, synthetic export. No saved sessions, external pages or device APIs.
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright-core');
const path = require('node:path');
const cwd = path.resolve(__dirname, '..');
const html = execFileSync(process.env.PYTHON || 'python3', ['-B', '-c', `
from pathlib import Path
from tempfile import TemporaryDirectory
from reports.html import generate_security_report

rows = {str(i): {"clients": set(), "data_packets": i} for i in range(13)}
with TemporaryDirectory() as d:
    print(generate_security_report(Path(d), "synthetic", rows).read_text(encoding="utf-8"))
`], {cwd, encoding: 'utf8'});

async function check() {
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM || '/usr/bin/chromium',
    headless: true
  });
  try {
    for (const width of [320, 768, 1280]) {
      for (const colorScheme of ['light', 'dark']) {
        const page = await browser.newPage({viewport: {width, height: 800}, colorScheme, offline: true});
        const failures = [];
        page.on('pageerror', error => failures.push(error.message));
        page.setDefaultTimeout(3000);
        await page.setContent(html);
        assert.equal(await page.locator('#count').innerText(), '13 of 13 rows');
        assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
        const field = page.getByRole('searchbox');
        await field.fill('  NETWORK 13  ');
        assert.equal(await page.locator('tbody tr:visible').count(), 1);
        await field.fill('none');
        assert.equal(await page.locator('#count').innerText(), 'No matching rows');
        await page.getByRole('button', {name:'Reset'}).click();
        assert.equal(await page.locator('tbody tr:visible').count(), 13);
        assert(await field.evaluate(input => document.activeElement === input));
        await page.emulateMedia({media:'print'});
        assert.equal(await field.isVisible(), false);
        assert.equal(await page.locator('body').evaluate(el => getComputedStyle(el).backgroundColor), 'rgb(255, 255, 255)');
        assert.deepEqual(failures, []);
        await page.close();
        console.log(width, colorScheme, 'OK');
      }
    }
  } finally {
    await browser.close();
  }
}
check().catch(error => {console.error(error); process.exitCode=1;});
