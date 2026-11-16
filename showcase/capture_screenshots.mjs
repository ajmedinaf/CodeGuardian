/**
 * Capture real interactive screenshots from one headless Chrome/Edge session.
 * No packages, browser extensions, remote dependencies, or mocked screenshots.
 *
 * Run from any directory: node showcase/capture_screenshots.mjs
 */
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname, extname, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const projectRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const screenshots = resolve(projectRoot, 'docs/showcase/screenshots');
const captured = [];
const profile = mkdtempSync(join(tmpdir(), 'codeguardian-capture-'));
const mime = {'.html':'text/html','.js':'text/javascript','.css':'text/css','.json':'application/json','.mmd':'text/plain','.svg':'image/svg+xml','.png':'image/png','.pdf':'application/pdf','.mp4':'video/mp4'};
const candidates = [
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe'
];
const browserPath = candidates.find((path) => existsSync(path)) || process.env.CHROME_PATH;
if (!browserPath) throw Error('Chrome/Edge executable not found; set CHROME_PATH');
mkdirSync(screenshots, {recursive: true});

const server = createServer((req, res) => {
  try {
    const pathname = decodeURIComponent(new URL(req.url, 'http://127.0.0.1').pathname);
    const local = resolve(projectRoot, '.' + pathname, pathname.endsWith('/') ? 'index.html' : '');
    if (local !== projectRoot && !local.startsWith(projectRoot + sep)) throw Error('Path outside repository');
    const data = readFileSync(local);
    res.writeHead(200, {'Content-Type': mime[extname(local)] || 'application/octet-stream','Cache-Control':'no-store'});
    res.end(data);
  } catch {
    res.writeHead(404, {'Content-Type':'text/plain'});
    res.end('Not found');
  }
});

function delay(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }
async function until(action, timeoutMs = 12000) {
  const end = Date.now() + timeoutMs;
  while (Date.now() < end) {
    const value = await action();
    if (value) return value;
    await delay(100);
  }
  throw Error('Timed out waiting for browser/readiness');
}
function getJSON(url) {
  return fetch(url).then((response) => {
    if (!response.ok) throw Error('CDP HTTP request failed: ' + response.status);
    return response.json();
  });
}
class CDP {
  constructor(socket) {
    this.socket = socket;
    this.sequence = 0;
    this.waiting = new Map();
    this.errors = [];
    socket.addEventListener('message', (event) => {
      const packet = JSON.parse(event.data);
      if (packet.method === 'Runtime.exceptionThrown') {
        this.errors.push(packet.params.exceptionDetails.text);
      }
      const job = this.waiting.get(packet.id);
      if (!job) return;
      this.waiting.delete(packet.id);
      if (packet.error) job.reject(Error(packet.error.message));
      else job.resolve(packet.result || {});
    });
    socket.addEventListener('close', () => {
      for (const job of this.waiting.values()) job.reject(Error('CDP socket closed'));
      this.waiting.clear();
    });
  }
  send(method, params = {}) {
    const id = ++this.sequence;
    return new Promise((resolve, reject) => {
      this.waiting.set(id, {resolve, reject});
      this.socket.send(JSON.stringify({id, method, params}));
    });
  }
  async evaluate(expression) {
    const result = await this.send('Runtime.evaluate', {
      expression, returnByValue:true, awaitPromise:true
    });
    if (result.exceptionDetails) throw Error('Browser evaluation failed: ' + result.exceptionDetails.text);
    return result.result && result.result.value;
  }
  async dimensions(width, height, mobile = false) {
    await this.send('Emulation.setDeviceMetricsOverride', {
      width, height, mobile, deviceScaleFactor:1, screenWidth:width, screenHeight:height
    });
  }
  async screenshot(name, condition) {
    if (condition) await until(async () => !!(await this.evaluate(condition)), 6000);
    await delay(150);
    const bytes = await this.send('Page.captureScreenshot', {format:'png', fromSurface:true, captureBeyondViewport:false});
    const path = join(screenshots, name);
    const png = Buffer.from(bytes.data, 'base64');
    if (png.length < 2000) throw Error('Suspiciously small screenshot: ' + name);
    writeFileSync(path, png);
    captured.push({file:name,bytes:png.length});
    process.stdout.write(name + ' (' + png.length + ' bytes)\n');
  }
  async screenshotElement(name,selector) {
    const box=await this.evaluate('(function(){var el=document.querySelector('+JSON.stringify(selector)+');if(!el)return null;var r=el.getBoundingClientRect();return {x:Math.round(r.x+scrollX),y:Math.round(r.y+scrollY),width:Math.ceil(r.width),height:Math.ceil(r.height)};})()');
    if(!box||box.width<200||box.height<200)throw Error('Cannot screenshot element '+selector);
    const result=await this.send('Page.captureScreenshot',{format:'png',fromSurface:true,captureBeyondViewport:true,clip:{...box,scale:1}});
    const bytes=Buffer.from(result.data,'base64');
    const path=join(screenshots,name);
    writeFileSync(path,bytes);
    captured.push({file:name,width:box.width,height:box.height,bytes:bytes.length});
    process.stdout.write(name+' ('+bytes.length+' bytes, '+box.width+'x'+box.height+')\n');
  }
  async to(id, extra = '') {
    await this.evaluate('document.getElementById(' + JSON.stringify(id) + ').scrollIntoView({behavior:"instant",block:"start"});' + extra);
    await delay(180);
  }
}

let browser, client, page;
try {
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  browser = spawn(browserPath, [
    '--headless=new', '--no-first-run', '--no-default-browser-check',
    '--disable-gpu', '--disable-extensions', '--hide-scrollbars',
    '--no-sandbox', '--remote-debugging-port=0',
    '--user-data-dir=' + profile, 'about:blank'
  ], {stdio:'ignore', windowsHide:true});
  const portFile = join(profile,'DevToolsActivePort');
  const debugPort = await until(async () => {
    if (!existsSync(portFile)) return null;
    const first = readFileSync(portFile, 'utf8').split(/\r?\n/)[0];
    return /^\d+$/.test(first) ? Number(first) : null;
  });
  const pages = await until(async () => {
    try { return await getJSON('http://127.0.0.1:' + debugPort + '/json/list'); }
    catch { return null; }
  });
  const target = pages.find((item) => item.type==='page');
  if (!target) throw Error('No Chrome page target');
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve,reject)=>{
    ws.addEventListener('open',resolve,{once:true});
    ws.addEventListener('error',reject,{once:true});
  });
  client = new CDP(ws);
  await client.send('Page.enable');
  await client.send('Runtime.enable');
  const browserVersion = await client.send('Browser.getVersion');
  const url = 'http://127.0.0.1:' + port + '/showcase/';
  await client.dimensions(1440,900);
  await client.send('Page.navigate',{url});
  await until(async () => await client.evaluate('document.readyState==="complete" && !!document.getElementById("heroTitle")'));
  await client.screenshot('hero-desktop.png');
  await client.dimensions(1440,990);
  await client.to('architecture','document.querySelector("[data-arch=llm]").click();');
  const architectureName = await client.evaluate('document.getElementById("archDetailTitle").textContent');
  if(!architectureName.includes('inside the agent')) throw Error('Architecture detail selection failed');
  await client.screenshot('architecture-desktop.png');
  await client.screenshotElement('architecture-full-desktop.png','#architecture');
  await client.to('flow','document.querySelectorAll("[data-step]")[3].click();');
  if(!(await client.evaluate('document.getElementById("flowCount").textContent')).startsWith('04 / 06'))throw Error('Walkthrough step selection failed');
  await client.screenshot('workflow-desktop.png');
  await client.to('case-study','document.getElementById("caseReal").click();');
  await client.evaluate('document.getElementById("caseAccept").click();');
  if(!(await client.evaluate('document.getElementById("caseStatus").textContent')).includes('Accepted'))throw Error('Acceptance preview failed');
  await client.evaluate('document.getElementById("caseAccept").click();');
  if(!(await client.evaluate('document.getElementById("caseStatus").textContent')).includes('not applied'))throw Error('Undo preview failed');
  // The independent fixture remains available after adding model-generated evidence.
  await client.evaluate('document.getElementById("caseFixture").click();');
  if((await client.evaluate('document.getElementById("codeBefore").textContent.trim()'))!=='value = 1'){
    throw Error('Independent mocked test fixture was overwritten');
  }
  await client.evaluate('document.getElementById("caseReal").click();');
  const proposalEvidence=JSON.parse(readFileSync(join(projectRoot,'docs/showcase/evidence/ollama-proposal.json'),'utf8'));
  const modelIssue=proposalEvidence.llm.calls[0].model_response.issues[0];
  const modelCall=proposalEvidence.llm.calls[0];
  const proposalReady='document.getElementById("modelProposal").getAttribute("data-state")==="verified"'
    +'&&document.getElementById("proposalAfter").textContent===' + JSON.stringify(modelIssue.proposed_code)
    +'&&document.getElementById("proposalBefore").textContent===' + JSON.stringify(modelIssue.original_code)
    +'&&document.getElementById("proposalTokens").textContent.trim()===' + JSON.stringify(String(modelCall.tokens.total))
    +'&&document.getElementById("proposalLatency").textContent.trim()===' + JSON.stringify(modelCall.elapsed_seconds.toFixed(3)+'s');
  await until(async()=>!!(await client.evaluate(proposalReady)),8000);
  await client.screenshot('case-study-desktop.png');
  await client.screenshotElement('case-study-full-desktop.png','#case-study');
  await client.to('modelProposal');
  await client.screenshot('case-proposal-desktop.png');
  await client.screenshotElement('case-proposal-full-desktop.png','#modelProposal');
  const modelProposalShown=await client.evaluate('({status:document.getElementById("proposalStatus").textContent, before:document.getElementById("proposalBefore").textContent, after:document.getElementById("proposalAfter").textContent, tokens:document.getElementById("proposalTokens").textContent, split:document.getElementById("proposalTokenSplit").textContent, latency:document.getElementById("proposalLatency").textContent, prompt:document.getElementById("proposalPrompt").textContent, sonar:document.getElementById("proposalSonar").textContent, sha:document.getElementById("proposalUnchanged").textContent})');
  if(!modelProposalShown.prompt.includes('MANUALLY-AUTHORED CONTROLLED DIAGNOSTIC')
      ||!modelProposalShown.status.includes('1 / 1 VALIDATED')
      ||!modelProposalShown.split.includes('548 PROMPT + 198 COMPLETION')
      ||modelProposalShown.sonar!=='0'
      ||!modelProposalShown.sha.includes('IDENTICAL')){
    throw Error('Model-generated proposal provenance is missing: '+JSON.stringify(modelProposalShown));
  }
  process.stdout.write('Controlled model proposal shown: '+JSON.stringify({...modelProposalShown,prompt:'[controlled prompt inspected]'})+'\n');
  await client.to('evidence');
  const qaCount = JSON.parse(readFileSync(join(projectRoot,'docs/showcase/quality/report.json'),'utf8')).summary.passed;
  const targetCount = JSON.parse(readFileSync(join(projectRoot,'docs/showcase/evidence/demo-summary.json'),'utf8')).checks_passed;
  const ollamaEvidence = JSON.parse(readFileSync(join(projectRoot,'docs/showcase/evidence/ollama-inference.json'),'utf8'));
  const localTokens = ollamaEvidence.inference.token_usage.total;
  const localDuration = ollamaEvidence.inference.wall_seconds.toFixed(2)+'s';
  const localIssues = ollamaEvidence.inference.issue_count;
  await client.screenshot('evidence-desktop.png',
    'document.getElementById("evidenceTests").textContent.trim()===' + JSON.stringify(String(qaCount)) +
    '&&document.getElementById("targetChecks").textContent.trim().startsWith(' + JSON.stringify(String(targetCount) + '/') + ')' +
    '&&document.getElementById("evidenceTokens").textContent.trim()===' + JSON.stringify(String(localTokens)) +
    '&&document.getElementById("inferenceLatency").textContent.trim()===' + JSON.stringify(localDuration));
  await client.screenshotElement('evidence-full-desktop.png','#evidence');
  const evidenceVisible = await client.evaluate('({checks:document.getElementById("targetChecks").textContent, qa:document.getElementById("evidenceTests").textContent, cache:document.getElementById("evidenceCache").textContent, cacheNote:document.getElementById("evidenceCacheNote").textContent, tokens:document.getElementById("evidenceTokens").textContent, tokenNote:document.getElementById("evidenceTokensNote").textContent, latency:document.getElementById("inferenceLatency").textContent, issueCount:document.getElementById("inferenceIssueCount").textContent, issueEvidence:document.getElementById("inferenceDescription").textContent})');
  if (evidenceVisible.issueCount.trim()!==String(localIssues) ||
      !evidenceVisible.tokenNote.includes('REAL LOCAL OLLAMA') ||
      !evidenceVisible.cacheNote.includes('STUB') ||
      !evidenceVisible.issueEvidence.includes('{"issues": []}')) {
    throw Error('Inconsistent local-inference or cache provenance labels: '+JSON.stringify(evidenceVisible));
  }
  process.stdout.write('Evidence shown: ' + JSON.stringify(evidenceVisible) + '\n');
  await client.dimensions(390,844,true);
  await client.send('Page.navigate',{url});
  await until(async () => await client.evaluate('document.readyState==="complete" && !!document.getElementById("heroTitle")'));
  const mobileWidth = await client.evaluate('document.documentElement.scrollWidth');
  process.stdout.write('Mobile viewport: '+JSON.stringify(await client.evaluate('({inner:innerWidth,outer:outerWidth,client:document.documentElement.clientWidth,body:document.body.scrollWidth,scale:devicePixelRatio})'))+'\n');
  if (mobileWidth > 390) {
    const overflowing = await client.evaluate('Array.from(document.querySelectorAll("body *")).filter(el=>el.getBoundingClientRect().right>document.documentElement.clientWidth+1).slice(0,12).map(el=>({tag:el.tagName,cls:el.className,left:Math.round(el.getBoundingClientRect().left),right:Math.round(el.getBoundingClientRect().right)}))');
    process.stdout.write('Mobile overflow diagnostics: ' + JSON.stringify(overflowing) + '\n');
    throw Error('Mobile horizontal overflow: content width ' + mobileWidth);
  }
  await client.evaluate('document.getElementById("navToggle").click();');
  if(await client.evaluate('document.getElementById("navToggle").getAttribute("aria-expanded")')!=='true')throw Error('Mobile navigation did not open');
  await client.evaluate('document.getElementById("navToggle").click();');
  await client.screenshot('hero-mobile.png');
  await client.to('architecture');
  await client.screenshot('architecture-mobile.png');
  await client.screenshotElement('architecture-full-mobile.png','#architecture');
  await client.to('evidence');
  await client.screenshotElement('evidence-full-mobile.png','#evidence');
  await client.to('modelProposal');
  await client.screenshot('case-proposal-mobile.png');
  await client.screenshotElement('case-proposal-full-mobile.png','#modelProposal');

  // A separate genuine CodeGuardian HTML report, generated from the pinned
  // Apache Commons Compress validation scenario; never a fabricated UI mockup.
  await client.dimensions(1440,900,false);
  const reportUrl='http://127.0.0.1:'+port+'/docs/showcase/evidence/demo-report.html';
  await client.send('Page.navigate',{url:reportUrl});
  await until(async()=>await client.evaluate('document.readyState==="complete" && !!document.querySelector("main .kicker")'));
  await client.screenshot('apache-real-report-desktop.png');
  await client.screenshotElement('apache-real-report-full.png','main');
  // Distinct standalone report generated from the actual model-produced edit.
  const generatedReportUrl='http://127.0.0.1:'+port+'/docs/showcase/evidence/ollama-proposal.html';
  await client.send('Page.navigate',{url:generatedReportUrl});
  await until(async()=>!!(await client.evaluate('document.readyState==="complete" && document.querySelector("main h1") && document.querySelector("main h1").textContent.includes("One real model proposal")')));
  const reportContainsModelChange=await client.evaluate('document.body.textContent.includes("The stream is closed in the ZIP archive context") && document.body.textContent.includes("Manual controlled diagnostic")');
  if(!reportContainsModelChange)throw Error('Standalone generated model proposal report lacks controlled provenance or actual replacement');
  await client.screenshot('ollama-generated-report-desktop.png');
  await client.screenshotElement('ollama-generated-report-full.png','main');
  if (client.errors.length) throw Error('Browser JavaScript exceptions: ' + client.errors.join(' | '));
  const manifest = {
    captured_at_utc:new Date().toISOString(),
    method:'Headless browser via Chrome DevTools Protocol, local HTTP server, one isolated session',
    browser:browserVersion.product,
    source_page:'showcase/index.html',
    additional_pages:['docs/showcase/evidence/demo-report.html','docs/showcase/evidence/ollama-proposal.html'],
    evidence_files:['docs/showcase/quality/report.json','docs/showcase/evidence/demo-summary.json','docs/showcase/evidence/demo-results.json','docs/showcase/evidence/ollama-inference.json','docs/showcase/evidence/ollama-proposal.json'],
    observed_metrics:evidenceVisible,
    observed_model_proposal:{
      status:modelProposalShown.status,
      original_code:modelProposalShown.before,
      proposed_code:modelProposalShown.after,
      token_total:modelProposalShown.tokens,
      token_split:modelProposalShown.split,
      wall_latency:modelProposalShown.latency,
      reported_sonarqube_findings:modelProposalShown.sonar,
      original_source_unchanged:modelProposalShown.sha,
      diagnostic_classification:proposalEvidence.classification
    },
    automated_checks:['Architecture selection','Workflow step 04','Code preview acceptance and undo','Original mocked case-study fixture remains intact','Controlled model-generated original and replacement match signed recorded JSON fields','Single CPU model call 14.290s and 746 tokens displayed','Prompt explicitly marked manually authored','Production CodeGuardian validation accepted 1/1 model-generated candidate','Source SHA unchanged and 0 SonarQube findings','Standalone generated HTML report includes model replacement and manual diagnostic','Evidence matches QA and controlled scenario JSON','Real independent Ollama inference 443 tokens and 4.27s latency retained','Cache explicitly labeled MODEL STUB','390px no horizontal overflow','Mobile menu toggles','No uncaught browser JavaScript exceptions'],
    screenshots:captured
  };
  writeFileSync(join(screenshots,'capture-manifest.json'),JSON.stringify(manifest,null,2)+'\n');
  process.stdout.write('PASS: real browser capture, live artifact metrics, 390px no overflow, no uncaught JS exceptions.\n');
} finally {
  try { client?.socket.close(); } catch {}
  try { browser?.kill(); } catch {}
  await new Promise((resolve) => server.close(resolve));
  try { rmSync(profile,{recursive:true,force:true,maxRetries:8,retryDelay:180}); } catch {}
}
