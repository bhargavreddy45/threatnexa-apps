import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { chromium } from 'playwright';

const apps = ['admin', 'level1', 'level2', 'level3'];
const viewports = [
  { width: 1366, height: 768 },
  { width: 1920, height: 1080 },
];

const browser = await chromium.launch({ headless: true });

try {
  for (const app of apps) {
    const fileUrl = pathToFileURL(path.resolve('apps', app, 'dist', 'index.html')).href;
    for (const vp of viewports) {
      const page = await browser.newPage({ viewport: vp });
      const errors = [];
      page.on('pageerror', (err) => errors.push(err.message));

      await page.goto(fileUrl, { waitUntil: 'domcontentloaded' });
      await page.waitForTimeout(400);

      const layout = await page.evaluate(() => {
        const rail = document.getElementById('tn-mnc-rail');
        const topbar = document.getElementById('tn-mnc-topbar');
        const header = document.querySelector('header.sticky, body > header');
        const chatBtn = document.getElementById('side-chat-toggle');

        const railRect = rail ? rail.getBoundingClientRect() : null;
        const topRect = topbar ? topbar.getBoundingClientRect() : null;
        const headRect = header ? header.getBoundingClientRect() : null;
        const chatRect = chatBtn && getComputedStyle(chatBtn).display !== 'none'
          ? chatBtn.getBoundingClientRect()
          : null;

        return {
          railWidth: railRect ? railRect.width : 0,
          topbarBottom: topRect ? topRect.bottom : 0,
          headerTop: headRect ? headRect.top : null,
          chatLeft: chatRect ? chatRect.left : null,
          chatHiddenUnderRail: Boolean(railRect && chatRect && chatRect.left < railRect.right - 2),
        };
      });

      await page.close();

      if (errors.length > 0) {
        throw new Error(`[${app} ${vp.width}x${vp.height}] JS pageerror: ${errors.join(' | ')}`);
      }
      if (layout.railWidth < 180) {
        throw new Error(`[${app} ${vp.width}x${vp.height}] Sidebar rail collapsed unexpectedly (${layout.railWidth}px)`);
      }
      if (layout.headerTop !== null && layout.headerTop < layout.topbarBottom - 2) {
        throw new Error(`[${app} ${vp.width}x${vp.height}] Header overlaps topbar (headerTop=${layout.headerTop}, topbarBottom=${layout.topbarBottom})`);
      }
      if (layout.chatHiddenUnderRail) {
        throw new Error(`[${app} ${vp.width}x${vp.height}] Chat button hidden under sidebar (chatLeft=${layout.chatLeft}, railWidth=${layout.railWidth})`);
      }
      console.log(`UI PASS: ${app} @ ${vp.width}x${vp.height} (rail=${Math.round(layout.railWidth)}px, topbarBottom=${Math.round(layout.topbarBottom)}px, headerTop=${layout.headerTop === null ? 'n/a' : Math.round(layout.headerTop) + 'px'})`);
    }
  }
} finally {
  await browser.close();
}
