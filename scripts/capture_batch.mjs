#!/usr/bin/env node
// Triple-viewport capture of jwt-inspector-guard Batch Inspector tab (CDP, no deps).
import { spawn } from 'node:child_process';
import fs from 'node:fs';

const OUT = '/home/zoth/NullAITech/jwt-inspector-guard/.verify_shots/batch';
const PORT = 9300 + Math.floor(Math.random() * 500);
const CHROME = 'google-chrome';
const BASE = 'http://127.0.0.1:8124/';
const VIEWPORTS = {
  mobile: { width: 390, height: 844, mobile: true, deviceScaleFactor: 2 },
  tablet: { width: 820, height: 1180, mobile: true, deviceScaleFactor: 1 },
  desktop: { width: 1440, height: 900, mobile: false, deviceScaleFactor: 1 },
};
const REAL_UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36';
fs.mkdirSync(OUT, { recursive: true });

const chrome = spawn(CHROME, [
  '--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu', '--no-proxy-server',
  `--remote-debugging-port=${PORT}`, '--no-first-run', '--no-default-browser-check',
  '--autoplay-policy=no-user-gesture-required', '--mute-audio', '--renderer-process-limit=2',
  `--user-data-dir=/tmp/ui-batch-${PORT}`, 'about:blank',
], { stdio: 'ignore' });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ws; let seq = 0; const pending = new Map(); let errors = [];

async function connect() {
  for (let i = 0; i < 60 && !ws; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json();
      const page = list.find((t) => t.type === 'page');
      if (page) ws = new WebSocket(page.webSocketDebuggerUrl);
    } catch {}
    if (!ws) await sleep(200);
  }
  if (!ws) throw new Error('Chrome did not expose a page target');
  await new Promise((r) => ws.addEventListener('open', r));
  ws.addEventListener('message', (e) => {
    const m = JSON.parse(e.data);
    if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
    if (m.method === 'Runtime.exceptionThrown') {
      const d = m.params.exceptionDetails; errors.push(d.exception?.description || d.text);
    }
    if (m.method === 'Runtime.consoleAPICalled' && m.params.type === 'error') {
      errors.push(m.params.args.map((a) => a.value ?? a.description).join(' '));
    }
  });
}
const send = (method, params = {}) => new Promise((r) => {
  const id = ++seq; pending.set(id, r); ws.send(JSON.stringify({ id, method, params }));
});
const evaluate = async (expression) => {
  const r = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
  if (r.result?.exceptionDetails) errors.push(r.result.exceptionDetails.exception?.description || r.result.exceptionDetails.text);
  return r.result?.result?.value;
};
async function shot(file) {
  const r = await send('Page.captureScreenshot', { format: 'jpeg', quality: 72 });
  if (r?.result?.data) fs.writeFileSync(`${OUT}/${file}`, Buffer.from(r.result.data, 'base64'));
}

const report = [];
try {
  await connect();
  await send('Runtime.enable'); await send('Page.enable'); await send('Network.enable');
  await send('Network.setUserAgentOverride', { userAgent: REAL_UA });

  for (const [vpName, vp] of Object.entries(VIEWPORTS)) {
    errors = [];
    await send('Page.navigate', { url: 'about:blank' });
    await send('Emulation.setDeviceMetricsOverride', vp);
    await send('Page.navigate', { url: BASE });
    await sleep(1800);

    // open the Batch tab
    await evaluate(`document.querySelector('#tabBtnBatch').click()`);
    await sleep(200);

    // populate sample tokens (pure JS)
    const sample = await evaluate(`(() => {
      const b64u = o => btoa(JSON.stringify(o)).replace(/=+$/,'').replace(/\\+/g,'-').replace(/\\//g,'_');
      const now = Math.floor(Date.now()/1000);
      const mk = (h,p,s='dGVzdHNpZw') => b64u(h)+'.'+b64u(p)+'.'+s;
      return [
        mk({alg:'none',typ:'JWT'}, {sub:'admin', role:'root'}),
        mk({alg:'HS256',typ:'JWT'}, {sub:'u1', exp: now-300}),
        mk({alg:'HS256',typ:'JWT'}, {sub:'svc', exp: now+3600, password:'hunter2', api_key:'k'.repeat(24)}),
        mk({alg:'RS256',typ:'JWT', jku:'https://evil.example/keys.json'}, {sub:'u2', exp: now-600}, ''),
        'bad.token.entry',
        mk({alg:'HS256',typ:'JWT'}, {sub:'u3', exp: now+7200})
      ];
    })()`);
    await evaluate("document.querySelector('#batchInput').value = " + JSON.stringify(sample.join('\n')));
    await evaluate(`document.querySelector('#batchRunBtn').click()`);
    await sleep(500);

    const metrics = await evaluate(`({
      overflowPx: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      summary: (document.querySelector('#batchSummary')||{}).innerText || '',
      tableRows: (document.querySelectorAll('#batchResults tbody tr')||[]).length,
      csvDisabled: (document.querySelector('#batchCsvBtn')||{}).disabled,
      tabSelected: (document.querySelector('#tabBtnBatch')||{}).getAttribute('aria-selected'),
      batchPanelActive: !!document.querySelector('#panelBatch.active'),
    })`);
    await shot(`${vpName}.jpg`);
    report.push({ viewport: vpName, ...metrics, errors: [...errors] });
    console.log(JSON.stringify(metrics));
  }
} finally {
  try { ws?.close(); } catch {}
  chrome.kill('SIGKILL');
}
console.log('REPORT_JSON=' + JSON.stringify(report));
const bad = report.some((r) => r.errors.length || r.overflowPx > 0 || r.tableRows !== 6 || r.tabSelected !== 'true' || !r.batchPanelActive);
process.exitCode = bad ? 1 : 0;
