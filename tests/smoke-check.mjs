import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const apps = ['admin', 'level1', 'level2', 'level3'];
const keyPattern = /re_[A-Za-z0-9]{20,}/;

for (const app of apps) {
  const htmlPath = path.join('apps', app, 'dist', 'index.html');
  const html = fs.readFileSync(htmlPath, 'utf8');

  if (!html.includes(`window.THREATNEXA_LOCKED_APP = "${app}"`)) {
    throw new Error(`Role lock missing or wrong in ${htmlPath}`);
  }
  if (keyPattern.test(html)) {
    throw new Error(`Hardcoded Resend API key detected in ${htmlPath}`);
  }
  if (!html.includes('tn-mnc-rail')) {
    throw new Error(`Enterprise left command rail missing in ${htmlPath}`);
  }

  const scripts = [...html.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/gi)];
  scripts.forEach((m, i) => {
    const code = m[1].trim();
    if (!code) return;
    const tmp = path.join(os.tmpdir(), `tn-smoke-${app}-${i}.js`);
    fs.writeFileSync(tmp, code);
    try {
      execFileSync('node', ['--check', tmp], { stdio: 'inherit' });
    } finally {
      fs.unlinkSync(tmp);
    }
  });
  console.log(`SMOKE PASS: ${app} (${scripts.length} scripts, role locked, enterprise rail active)`);
}

// Verify Cloudflare Worker ES module syntax
const workerSrc = fs.readFileSync(path.join('backend', 'cloudflare-worker', 'worker.js'), 'utf8');
if (keyPattern.test(workerSrc)) {
  throw new Error('Hardcoded Resend key detected in worker.js');
}
const tmpWorker = path.join(os.tmpdir(), 'tn-smoke-worker.mjs');
fs.writeFileSync(tmpWorker, workerSrc);
try {
  execFileSync('node', ['--check', tmpWorker], { stdio: 'inherit' });
} finally {
  fs.unlinkSync(tmpWorker);
}
console.log('SMOKE PASS: Cloudflare Worker proxy valid ESM, zero hardcoded secrets');
