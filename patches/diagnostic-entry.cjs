'use strict';

// This entry is deliberately diagnostic-only. It never loads the account UI,
// official credentials, or the original application entry.
const fs = require('node:fs');
const path = require('node:path');
const electron = require('electron');
const {app, BrowserWindow, session} = electron;
const guard = require('./guard-bootstrap.cjs');
const configPath = process.env.CLAUDEGUARDED_DIAGNOSTIC_CONFIG;
if (!configPath) process.exit(64);
const stat = fs.lstatSync(configPath);
if (!stat.isFile() || stat.isSymbolicLink() || stat.uid !== process.getuid() ||
    (stat.mode & 0o077) !== 0 || stat.size > 8192) process.exit(65);
const directory = fs.realpathSync(path.dirname(configPath));
const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
if (config.mode === 'official-modules') {
  // CommonJS wrapper permits this top-level return; the official run owns the process.
  require('./claudeguarded-official.cjs').run(config, directory, guard);
  return;
}
if (config.mode !== 'local-diagnostic') process.exit(66);
for (const key of ['trapPort', 'stunPort']) {
  if (!Number.isInteger(config[key]) || config[key] < 1024 || config[key] > 65535) process.exit(67);
}
const proxy = guard.validateProxy(config.proxyUrl);
app.setName('Claude Guarded Diagnostic');
app.setPath('userData', path.join(directory, 'profile'));
app.setPath('logs', path.join(directory, 'logs'));
let finished = false;
let window;
const result = {schema: 'claudeguarded-local-diagnostic/v1', all_chain_ready: false,
  scope: 'One account-free diagnostic WebContents using the packaged Electron runtime',
  native_dns_packet_capture: 'UNVERIFIED', official_business_paths: 'NOT_RUN'};

function finish(ok, error) {
  if (finished) return;
  finished = true;
  result.probes_ok = ok;
  if (error) result.error = {name: error.name, code: error.code || null,
    message: String(error.message || error).slice(0, 240)};
  fs.writeFileSync(path.join(directory, 'result.json'), JSON.stringify(result, null, 2), {mode: 0o600});
  window?.destroy();
  app.exit(ok ? 0 : 1);
}
process.on('uncaughtException', error => finish(false, error));
process.on('unhandledRejection', error => finish(false, error));
const guards = guard.installElectronGuards(electron, proxy, error => finish(false, error));
guard.lockNodeDnsAndUdp();
setTimeout(() => finish(false, new Error('Diagnostic deadline exceeded')), 20000);

app.whenReady().then(async () => {
  app.dock?.hide();
  await guards.ready(session.defaultSession);
  window = new BrowserWindow({show: false, webPreferences: {
    partition: 'claudeguarded-local-diagnostic', sandbox: true,
    nodeIntegration: false, contextIsolation: true, devTools: false,
  }});
  const contents = window.webContents;
  await guards.ready(contents.session);
  await window.loadURL('data:text/html,<meta charset="utf-8"><title>Local guard probe</title>');
  result.webrtc_policy = contents.getWebRTCIPHandlingPolicy();
  result.renderer_sandbox = contents.getLastWebPreferences().sandbox === true;
  result.resolver_rules_present = app.commandLine.getSwitchValue('host-resolver-rules').includes('MAP * ~NOTFOUND');
  result.no_sandbox_switch = app.commandLine.hasSwitch('no-sandbox');
  const response = await contents.session.fetch(`http://127.0.0.1:${config.trapPort}/probe`);
  result.http_proxy_marker = (await response.text()) === 'claudeguarded-proxy-fixture';
  try { await contents.session.resolveHost('probe.localhost'); }
  catch (error) { result.named_electron_dns_denied = error.code === 'ECLAUDEGUARDED_DNS'; }
  try { await require('node:dns/promises').lookup('probe.localhost'); }
  catch (error) { result.named_node_dns_denied = error.code === 'ECLAUDEGUARDED_DNS'; }
  result.ice = await contents.executeJavaScript(`(async () => {
    const pc = new RTCPeerConnection({iceServers:[{urls:'stun:127.0.0.1:${config.stunPort}'}]});
    let count = 0; const types = {};
    let resolveDone;
    const done = new Promise(resolve => { resolveDone = resolve; });
    pc.onicecandidate = event => {
      if (!event.candidate) return resolveDone();
      count++; const type = event.candidate.type || 'unknown';
      types[type] = (types[type] || 0) + 1;
    };
    pc.onicegatheringstatechange = () => { if (pc.iceGatheringState === 'complete') resolveDone(); };
    pc.createDataChannel('local-fixture');
    await pc.setLocalDescription(await pc.createOffer());
    await Promise.race([done, new Promise(resolve => setTimeout(resolve, 5000))]);
    const value = {candidate_count:count, types, gathering_state:pc.iceGatheringState};
    pc.close(); return value;
  })()`);
  // Only the runner's private local proxy is stopped; never an instance's shared proxy port.
  fs.writeFileSync(path.join(directory, 'stop-private-proxy'), '', {mode: 0o600});
  const deadline = Date.now() + 3000;
  while (!fs.existsSync(path.join(directory, 'private-proxy-stopped'))) {
    if (Date.now() > deadline) throw new Error('Private proxy stop was not acknowledged');
    await new Promise(resolve => setTimeout(resolve, 25));
  }
  await contents.session.closeAllConnections();
  try {
    await contents.session.fetch(`http://127.0.0.1:${config.trapPort}/after-proxy-stop`);
    result.proxy_failure_denied = false;
  } catch { result.proxy_failure_denied = true; }
  const ok = result.webrtc_policy === 'disable_non_proxied_udp' && result.renderer_sandbox &&
    !result.no_sandbox_switch && result.resolver_rules_present && result.http_proxy_marker &&
    result.named_electron_dns_denied && result.named_node_dns_denied &&
    result.ice.candidate_count === 0 && result.ice.gathering_state === 'complete' && result.proxy_failure_denied;
  finish(ok);
}).catch(error => finish(false, error));
