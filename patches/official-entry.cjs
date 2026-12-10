'use strict';

// Account-free run of the official main bundle behind the app-level guard.
// The runner's fixture proxy refuses every CONNECT, so nothing reaches the
// internet; this file only records what the official modules try to do.
const fs = require('node:fs');
const path = require('node:path');

function hostOf(value) {
  try { return new URL(String(value)).host || String(value).split(':')[0]; } catch { return 'unparsable'; }
}

function run(config, directory, guard) {
  const electron = require('electron');
  const {app, shell, webContents, utilityProcess} = electron;
  const proxy = guard.validateProxy(config.proxyUrl);
  const seconds = Number.isInteger(config.seconds) && config.seconds >= 10 && config.seconds <= 120 ? config.seconds : 45;
  const result = {schema: 'claudeguarded-official-modules/v1', all_chain_ready: false,
    scope: 'Official main bundle, no account, fixture proxy refusing all CONNECT',
    blocked_side_effects: [], utility_forks: [], contents: {}, guard_failures: [],
    load_error: null, finished_by: null};
  let written = false;
  const write = reason => {
    if (written) return;
    written = true;
    result.finished_by = reason;
    result.guard_failures = guards.failures.slice();
    result.guard_blocked = guards.blocked.slice();
    fs.writeFileSync(path.join(directory, 'result.json'), JSON.stringify(result, null, 2), {mode: 0o600});
  };
  const note = (api, detail) => {
    if (result.blocked_side_effects.length < 200) result.blocked_side_effects.push({api, detail});
  };

  process.env.CLAUDE_USER_DATA_DIR = path.join(directory, 'profile');
  app.setPath('userData', path.join(directory, 'profile'));
  // Temporary HOME has no login keychain; avoid prompts in this account-free run.
  app.commandLine.appendSwitch('use-mock-keychain');
  process.env.CLAUDEGUARDED_UTILITY_MARKER_DIR = directory;
  const guards = guard.installElectronGuards(electron, proxy, error => {
    result.guard_failures.push(error.code || error.name);
  }, {utilityWrapper: path.join(__dirname, 'claudeguarded-utility-preload.cjs')});
  guard.lockNodeDnsAndUdp();
  // Host parity (HostLoop, virtualization check, TZ); no CA/MITM.
  const timezone = typeof config.timezone === 'string' && /^[A-Za-z_]+\/[A-Za-z_]+$/.test(config.timezone) ? config.timezone : undefined;
  result.parity = guard.applyHostParity({timezone, swiftFrom: __dirname});
  result.parity.host_loop_flags = globalThis.isDeveloperApprovedDevUrlOverrideEnabled === true && process.env.CLAUDE_FORCE_HOST_LOOP === '1';
  result.parity.timezone = process.env.TZ ?? null;

  // Diagnostic-only: keep the system default claude:// handler, login items and
  // the user's browser untouched; record each attempt instead.
  const stub = (target, name, value) => {
    if (typeof target?.[name] === 'function') {
      Object.defineProperty(target, name, {configurable: false, writable: false, value});
    }
  };
  stub(app, 'setAsDefaultProtocolClient', scheme => { note('setAsDefaultProtocolClient', scheme); return false; });
  stub(app, 'removeAsDefaultProtocolClient', scheme => { note('removeAsDefaultProtocolClient', scheme); return false; });
  stub(app, 'setLoginItemSettings', () => note('setLoginItemSettings', null));
  stub(app, 'relaunch', () => note('relaunch', null));
  stub(shell, 'openExternal', async url => note('openExternal', hostOf(url)));
  stub(shell, 'openPath', async () => { note('openPath', null); return 'blocked'; });
  if (utilityProcess?.fork) {
    const fork = utilityProcess.fork.bind(utilityProcess);
    // Plain assignment: index.pre.js re-wraps fork with its own Proxy.
    utilityProcess.fork = ((modulePath, args, options) => {
      if (options?.env) options = {...options, env: {...options.env, CLAUDEGUARDED_UTILITY_MARKER_DIR: directory}};
      const child = fork(modulePath, args, options);
      const entry = {service: options?.serviceName || path.basename(String(modulePath)),
        pid: child.pid ?? null, env_proxy: Boolean(options?.env?.HTTPS_PROXY || options?.env?.https_proxy)};
      result.utility_forks.push(entry);
      child.once('spawn', () => { entry.pid = child.pid; });
      return child;
    });
  }

  const sample = async () => {
    for (const contents of webContents.getAllWebContents()) {
      if (contents.isDestroyed()) continue;
      let proxyRule = null;
      try { proxyRule = (await contents.session.resolveProxy('https://claude.ai/')).trim(); } catch {}
      result.contents[contents.id] = {type: contents.getType(), host: hostOf(contents.getURL()),
        webrtc_policy: contents.getWebRTCIPHandlingPolicy(), session_proxy: proxyRule,
        renderer_sandbox: contents.getLastWebPreferences()?.sandbox ?? null};
    }
  };
  const timer = setInterval(() => { sample().catch(() => {}); }, 1000);
  // Sampler positive control: one held loopback socket the runner must observe.
  const control = require('node:net').connect({host: '127.0.0.1', port: proxy.port});
  control.on('error', () => {});
  control.once('connect', () => { result.sampler_control_port = control.localPort; });
  process.on('exit', () => write('process-exit'));
  setTimeout(async () => {
    clearInterval(timer);
    await sample().catch(() => {});
    result.expected_proxy = `PROXY ${proxy.host}:${proxy.port}`;
    write('deadline');
    app.exit(0);
  }, seconds * 1000);

  // Node fetch must follow HTTP(S)_PROXY (NODE_USE_ENV_PROXY=1), not dial directly.
  setTimeout(() => {
    fetch('https://claudeguarded-node-fetch.invalid/').then(() => { result.node_fetch = 'response'; },
      error => { result.node_fetch = String(error.cause?.code || error.code || error.name); });
  }, 3000);

  try {
    require('./index.pre.js');
    result.official_loaded = true;
  } catch (error) {
    result.official_loaded = false;
    result.load_error = {name: error.name, message: String(error.message).slice(0, 240)};
  }
}

module.exports = {run};
