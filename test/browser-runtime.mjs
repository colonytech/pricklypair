import { existsSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const modulePath = process.env.PRICKLYPAIR_PLAYWRIGHT_MODULE;
const { chromium } = await import(modulePath ? pathToFileURL(modulePath).href : 'playwright');
const brave = '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser';
const executablePath = process.env.PRICKLYPAIR_BROWSER ||
  (process.platform === 'darwin' && existsSync(brave) ? brave : undefined);

export function launchBrowser() {
  return chromium.launch({
    executablePath, headless: true,
    args: ['--disable-features=AutofillEnableAccountWalletStorage']
  });
}
