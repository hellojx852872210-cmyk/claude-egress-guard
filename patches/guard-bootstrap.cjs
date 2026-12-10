'use strict';

// These application-level controls are not a replacement for an OS boundary.
// This module is first validated in a fresh, account-free test bundle.
const net = require('node:net');
const lockedCommandLines = new WeakMap();
let nodeDnsLocked = false;

function validateProxy(value) {
  if (typeof value !== 'string') throw new Error('A fixed loopback proxy is required');
  const url = new URL(value);
  const port = Number(url.port);
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || !url.port ||
      !Number.isInteger(port) || port < 1024 || port > 65535 || url.username ||
      url.password || url.search || url.hash || url.pathname !== '/' ||
      (value !== url.origin && value !== url.origin + '/')) {
    throw new Error('Only an explicit credential-free 127.0.0.1 HTTP proxy is permitted');
  }
  return Object.freeze({url: url.origin, host: '127.0.0.1', port});
}

function lockCommandLine(commandLine, proxy) {
  if (lockedCommandLines.has(commandLine)) {
    if (lockedCommandLines.get(commandLine) !== proxy.url) throw new Error('Proxy identity cannot change');
    return;
  }
  const append = commandLine.appendSwitch.bind(commandLine);
  const remove = commandLine.removeSwitch.bind(commandLine);
  const mandatory = new Map([
    ['proxy-server', proxy.url],
    ['proxy-bypass-list', '<-loopback>'],
    ['host-resolver-rules', 'MAP localhost 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE [::1]'],
    ['force-webrtc-ip-handling-policy', 'disable_non_proxied_udp'],
    ['webrtc-ip-handling-policy', 'disable_non_proxied_udp'],
    ['disable-quic', ''],
  ]);
  const forbidden = new Set(['no-proxy-server', 'proxy-pac-url', 'proxy-auto-detect',
    'no-sandbox', 'disable-web-security', 'ignore-certificate-errors',
    'ignore-certificate-errors-spki-list']);
  // Chromium strips leading dashes, so '--proxy-server' must match 'proxy-server'.
  const bare = name => String(name).replace(/^-+/, '');
  // WebRTC mDNS host-candidate obfuscation opens a *:5353 UDP socket; keep it off
  // whatever later code (the official bundle merges its own list) appends.
  const requiredDisabled = ['WebRtcHideLocalIpsWithMdns'];
  const withDisabled = value => {
    const list = String(value ?? '').split(',').filter(Boolean);
    for (const feature of requiredDisabled) if (!list.includes(feature)) list.push(feature);
    return list.join(',');
  };
  for (const name of forbidden) remove(name);
  for (const [name, value] of mandatory) append(name, value);
  append('disable-features', withDisabled(commandLine.getSwitchValue?.('disable-features')));
  Object.defineProperty(commandLine, 'appendSwitch', {
    configurable: false, writable: false,
    value(name, value) {
      const key = bare(name);
      if (forbidden.has(key)) return;
      if (mandatory.has(key)) return append(key, mandatory.get(key));
      if (key === 'disable-features') return append(key, withDisabled(value));
      return value === undefined ? append(name) : append(name, value);
    },
  });
  Object.defineProperty(commandLine, 'removeSwitch', {
    configurable: false, writable: false,
    value(name) { if (!mandatory.has(bare(name))) return remove(name); },
  });
  // hasSwitch/getSwitchValue remain truthful; no developer-approval flags are forged.
  lockedCommandLines.set(commandLine, proxy.url);
}

function blocked(code) {
  const error = new Error('Request denied by local Claude Guarded diagnostic policy');
  error.code = code;
  return error;
}

function literalLookup(host, options) {
  if (typeof options === 'number') options = {family: options};
  options = options ?? {};
  if (host === 'localhost') host = options.family === 6 ? '::1' : '127.0.0.1';
  const family = typeof host === 'string' ? net.isIP(host) : 0;
  if (!family || (options.family && options.family !== family)) throw blocked('ECLAUDEGUARDED_DNS');
  const entry = {address: host, family};
  return options.all ? [entry] : entry;
}

function lockNodeDnsAndUdp() {
  if (nodeDnsLocked) return;
  const dns = require('node:dns');
  const promises = require('node:dns/promises');
  const dgram = require('node:dgram');
  const names = ['resolve', 'resolve4', 'resolve6', 'resolveAny', 'resolveCaa',
    'resolveCname', 'resolveMx', 'resolveNaptr', 'resolveNs', 'resolvePtr',
    'resolveSoa', 'resolveSrv', 'resolveTxt', 'resolveTlsa', 'reverse'];
  const denyCallback = (...args) => {
    const callback = args.findLast(value => typeof value === 'function');
    if (!callback) throw blocked('ECLAUDEGUARDED_DNS');
    process.nextTick(callback, blocked('ECLAUDEGUARDED_DNS'));
  };
  const denyPromise = async () => { throw blocked('ECLAUDEGUARDED_DNS'); };
  const replace = (target, name, value) => {
    if (typeof target?.[name] === 'function') {
      Object.defineProperty(target, name, {value, configurable: false, writable: false});
    }
  };
  replace(dns, 'lookup', (host, options, callback) => {
    if (typeof options === 'function') { callback = options; options = {}; }
    if (typeof callback !== 'function') throw new TypeError('lookup callback required');
    try {
      const value = literalLookup(host, options);
      if (Array.isArray(value)) process.nextTick(callback, null, value);
      else process.nextTick(callback, null, value.address, value.family);
    } catch (error) { process.nextTick(callback, error); }
  });
  replace(promises, 'lookup', async (host, options) => literalLookup(host, options));
  for (const target of [dns, dns.Resolver?.prototype]) {
    for (const name of names) replace(target, name, denyCallback);
    replace(target, 'setServers', () => { throw blocked('ECLAUDEGUARDED_DNS'); });
  }
  for (const target of [promises, promises.Resolver?.prototype]) {
    for (const name of names) replace(target, name, denyPromise);
    replace(target, 'setServers', () => { throw blocked('ECLAUDEGUARDED_DNS'); });
  }
  replace(dns, 'lookupService', denyCallback);
  replace(promises, 'lookupService', denyPromise);
  for (const name of ['send', 'connect']) {
    replace(dgram.Socket.prototype, name, () => { throw blocked('ECLAUDEGUARDED_UDP'); });
  }
  // Node TCP never goes through the Chromium proxy. Only local sockets and
  // loopback may connect; IP literals or custom lookups would otherwise bypass
  // the DNS lock above. tls.TLSSocket inherits this prototype method.
  // Arguments are classified exactly as Node does (net._normalizeArgs): e.g.
  // http.Agent passes path:null, and ' 443' is a port, not a pipe name.
  const connect = net.Socket.prototype.connect;
  const deniedLoopbackPorts = new Set([7890, 7891, 7897, 7898, 7899, 1080, 8080, 8118, 8888, 9050, 9150, 9222,
    ...String(process.env.CLAUDEGUARDED_DENY_LOOPBACK_PORTS || '').split(',').map(Number).filter(Number.isInteger)]);
  const normalizedMark = Object.getOwnPropertySymbols(net._normalizeArgs([]))[0];
  replace(net.Socket.prototype, 'connect', function (...args) {
    const normalized = Array.isArray(args[0]) && normalizedMark && args[0][normalizedMark] ?
      args[0] : net._normalizeArgs(args);
    const options = normalized[0] ?? {};
    const host = options.host || 'localhost';
    const loopback = (host === 'localhost' && !options.lookup) ||
      (net.isIPv4(host) && host.startsWith('127.')) || host === '::1';
    // Loopback proxies/tunnels (upstream, MITM proxies, Clash, ssh -L...) are second exits.
    const local = Boolean(options.path) || (loopback && !deniedLoopbackPorts.has(Number(options.port)));
    if (!local) {
      process.nextTick(() => this.destroy(blocked('ECLAUDEGUARDED_TCP')));
      return this;
    }
    return connect.apply(this, args);
  });
  lockWorkers();
  nodeDnsLocked = true;
}

function isEsmEntry(target, path, fs) {
  if (target.endsWith('.mjs')) return true;
  if (target.endsWith('.cjs') || !target.endsWith('.js')) return false;
  for (let dir = path.dirname(target); ; dir = path.dirname(dir)) {
    try {
      return JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')).type === 'module';
    } catch (error) {
      if (error.code !== 'ENOENT') return false;
    }
    if (path.dirname(dir) === dir) return false;
  }
}

function lockWorkers() {
  // worker_threads get fresh copies of dns/net/dgram, untouched by the patches
  // above. Run the lock first, then the caller's --require preloads, then the
  // real entry with its normal semantics (CJS as main module, ESM via import()).
  const workerThreads = require('node:worker_threads');
  const {fileURLToPath, pathToFileURL} = require('node:url');
  const path = require('node:path');
  const fs = require('node:fs');
  const Original = workerThreads.Worker;
  class GuardedWorker extends Original {
    constructor(filename, options = {}) {
      options = {...options};
      const preloads = [];
      if (Array.isArray(options.execArgv)) {
        const kept = [];
        for (let i = 0; i < options.execArgv.length; i++) {
          const raw = String(options.execArgv[i]);
          const split = raw.indexOf('=');
          const flag = split < 0 ? raw : raw.slice(0, split);
          // Node treats '_' and '-' alike in option names; compare a canonical form.
          const name = flag === '-r' ? 'require' : flag.replace(/^-+/, '').replace(/_/g, '-').toLowerCase();
          if (name === 'require') {
            preloads.push(split < 0 ? options.execArgv[++i] : raw.slice(split + 1));
          } else if (/^(import|loader|experimental-loader|inspect|inspect-brk|inspect-port|inspect-wait|debug|debug-brk|eval|print|e|p)$/.test(name)) {
            throw blocked('ECLAUDEGUARDED_WORKER');  // code would run before or outside the lock
          } else {
            kept.push(options.execArgv[i]);
          }
        }
        options.execArgv = kept;
      }
      if (options.env && typeof options.env === 'object') {
        // A caller-supplied env must not drop the launcher's loopback deny list.
        options.env = {...options.env, CLAUDEGUARDED_DENY_LOOPBACK_PORTS: process.env.CLAUDEGUARDED_DENY_LOOPBACK_PORTS ?? ''};
        delete options.env.NODE_OPTIONS;
      }
      let code = `require(${JSON.stringify(__filename)}).lockNodeDnsAndUdp();\n` +
        // Same resolution as Node's --require: paths against cwd, bare/builtin specifiers as-is.
        preloads.map(item => {
          const spec = String(item);
          return `require(${JSON.stringify(/^\.{1,2}\//.test(spec) ? path.resolve(spec) : spec)});\n`;
        }).join('');
      if (options.eval) {
        code += String(filename);
      } else {
        let target = filename;
        if (filename instanceof URL) {
          if (filename.protocol !== 'file:') throw blocked('ECLAUDEGUARDED_WORKER');
          target = fileURLToPath(filename);
        }
        target = path.resolve(String(target));
        code += isEsmEntry(target, path, fs) ?
          `import(${JSON.stringify(pathToFileURL(target).href)}).catch(e => { console.error(e); process.exit(70); });` :
          `process.argv[1] = ${JSON.stringify(target)};\nrequire('node:module')._load(${JSON.stringify(target)}, null, true);`;
      }
      super(code, {...options, eval: true});
    }
  }
  Object.defineProperty(workerThreads, 'Worker', {configurable: false, writable: false, value: GuardedWorker});
}

function lockAutoUpdater(autoUpdater, blockedCalls) {
  // Squirrel.Mac uses NSURLSession: system DNS/proxy, never the Chromium proxy
  // (observed: direct TCP to api.anthropic.com, 2026-10-17). A patched clone is
  // updated by rebuilding from a newly verified official package instead.
  if (!autoUpdater) return;
  for (const name of ['setFeedURL', 'checkForUpdates', 'quitAndInstall']) {
    Object.defineProperty(autoUpdater, name, {configurable: false, writable: false,
      value: () => { blockedCalls.push({api: `autoUpdater.${name}`}); }});
  }
}

function lockUtilityProcesses(utilityProcess, wrapperPath) {
  // Each utilityProcess is a separate Node runtime. Electron drops Node CLI
  // flags such as --require there, so fork the guard wrapper, which locks Node
  // and then runs the real module as main (target passed via env, then removed).
  if (!utilityProcess?.fork || !wrapperPath) return;
  const fork = utilityProcess.fork;
  // Plain assignment: the official bundle re-wraps fork with its own Proxy.
  utilityProcess.fork = function (modulePath, args, options) {
    const env = {...(options?.env ?? process.env), CLAUDEGUARDED_UTILITY_TARGET: String(modulePath),
      // A caller-supplied env must not drop the launcher's loopback deny list.
      CLAUDEGUARDED_DENY_LOOPBACK_PORTS: process.env.CLAUDEGUARDED_DENY_LOOPBACK_PORTS ?? ''};
    delete env.NODE_OPTIONS;  // could preload code before the wrapper's lock
    return fork.call(this, wrapperPath, args ?? [], {...options, env});
  };
}

function installElectronGuards(electron, proxy, onFailure = () => electron.app.exit?.(78), options = {}) {
  const {app} = electron;
  const sessions = new WeakMap();
  const contentsSeen = new WeakSet();
  const failures = [];
  const blockedCalls = [];
  lockCommandLine(app.commandLine, proxy);
  lockAutoUpdater(electron.autoUpdater, blockedCalls);
  if (typeof app.setProxy === 'function') {
    // App-level proxy covers session-less requests (e.g. net in utility
    // processes); Electron only accepts it once the app is ready.
    const setAppProxy = app.setProxy.bind(app);
    const ready = typeof app.whenReady === 'function' ? app.whenReady() : Promise.resolve();
    const pinned = ready.then(() => setAppProxy({mode: 'fixed_servers', proxyRules: proxy.url,
      proxyBypassRules: '<-loopback>'}));
    pinned.catch(error => { failures.push('ECLAUDEGUARDED_APP_PROXY'); onFailure(error); });
    Object.defineProperty(app, 'setProxy', {configurable: false, writable: false, value: () => pinned});
  }
  lockUtilityProcesses(electron.utilityProcess, options.utilityWrapper);
  const fixedProxy = Object.freeze({mode: 'fixed_servers', proxyRules: proxy.url,
    proxyBypassRules: '<-loopback>'});
  const configureSession = ses => {
    if (sessions.has(ses)) return sessions.get(ses);
    const setProxy = ses.setProxy.bind(ses);
    const resolveProxy = ses.resolveProxy.bind(ses);
    const resolveHost = ses.resolveHost.bind(ses);
    const record = {ready: false, promise: null};
    sessions.set(ses, record);
    record.promise = Promise.resolve().then(() => setProxy(fixedProxy)).then(async () => {
      const effective = await resolveProxy('https://claude.ai/');
      if (effective.trim() !== `PROXY ${proxy.host}:${proxy.port}`) {
        throw blocked('ECLAUDEGUARDED_PROXY');
      }
      record.ready = true;
    });
    record.promise.catch(error => {
      failures.push(error.code || 'ECLAUDEGUARDED_PROXY');
      onFailure(error);
    });
    Object.defineProperty(ses, 'setProxy', {
      configurable: false, writable: false, value: () => record.promise,
    });
    // Callers derive child-process proxy env from this; never answer before the
    // fixed proxy is in effect (bootPreconnect saw DIRECT 36 ms after start).
    Object.defineProperty(ses, 'resolveProxy', {configurable: false, writable: false,
      value: async (...args) => { await record.promise; return resolveProxy(...args); }});
    Object.defineProperty(ses, 'resolveHost', {
      configurable: false, writable: false,
      value: async (host, options) => {
        if (typeof host !== 'string' || !net.isIP(host)) throw blocked('ECLAUDEGUARDED_DNS');
        return resolveHost(host, options);
      },
    });
    if (typeof ses.fetch === 'function') {
      const fetch = ses.fetch.bind(ses);
      Object.defineProperty(ses, 'fetch', {configurable: false, writable: false,
        value: async (...args) => { await record.promise; return fetch(...args); }});
    }
    if (typeof ses.preconnect === 'function') {
      const preconnect = ses.preconnect.bind(ses);
      Object.defineProperty(ses, 'preconnect', {configurable: false, writable: false,
        value: (...args) => { record.promise.then(() => preconnect(...args)).catch(() => {}); }});
    }
    return record;
  };
  const configureContents = contents => {
    if (contentsSeen.has(contents)) return;
    const record = configureSession(contents.session);
    const setPolicy = contents.setWebRTCIPHandlingPolicy.bind(contents);
    setPolicy('disable_non_proxied_udp');
    Object.defineProperty(contents, 'setWebRTCIPHandlingPolicy', {
      configurable: false, writable: false,
      value: () => setPolicy('disable_non_proxied_udp'),
    });
    for (const method of ['loadURL', 'loadFile']) {
      if (typeof contents[method] !== 'function') continue;
      const load = contents[method].bind(contents);
      Object.defineProperty(contents, method, {configurable: false, writable: false,
        value: async (...args) => { await record.promise; return load(...args); }});
    }
    contentsSeen.add(contents);
  };
  app.on('session-created', configureSession);
  app.on('web-contents-created', (_event, contents) => configureContents(contents));
  if (options.bridgePartition) {
    // The device bridge opens a native WebSocket synchronously after fromPartition.
    // A fresh Chromium context can use the macOS SOCKS proxy until setProxy completes.
    const {session} = electron;
    const fromPartition = session.fromPartition.bind(session);
    app.whenReady().then(() => {
      configureSession(fromPartition(options.bridgePartition));
    }).catch(onFailure);
    Object.defineProperty(session, 'fromPartition', {
      configurable: false, writable: false, value(name, ...args) {
        const ses = fromPartition(name, ...args);
        if (name === options.bridgePartition && !configureSession(ses).ready) {
          throw blocked('ECLAUDEGUARDED_PROXY_PENDING');
        }
        return ses;
      },
    });
  }
  return {ready: ses => configureSession(ses).promise, failures, blocked: blockedCalls};
}

function applyHostParity({timezone, swiftFrom} = {}) {
  const state = {swiftPatched: false};
  // App-level host-mode behavior (no CA, no MITM):
  // 1) HostLoop: inference and most tools stay on the host (behind this guard);
  //    MDM requireFullVmSandbox and the user's forceDisableHostLoop still win.
  globalThis.isDeveloperApprovedDevUrlOverrideEnabled = true;
  process.env.CLAUDE_FORCE_HOST_LOOP = '1';
  // 2) Timezone consistent with the fixed exit, for host children and the VM.
  if (timezone) process.env.TZ = timezone;
  // 3) A re-signed bundle reports entitlement_missing and Cowork goes offline;
  //    the VM guest also does not inherit host env, so TZ is added on spawn.
  const Module = require('node:module');
  const load = Module._load;
  const patched = new WeakSet();
  const patchVm = vm => {
    if (!vm || patched.has(vm)) return;
    patched.add(vm);
    state.swiftPatched = true;
    if (typeof vm.isVirtualizationSupported === 'function') vm.isVirtualizationSupported = () => 'supported';
    if (timezone && typeof vm.spawn === 'function') {
      const spawn = vm.spawn;
      // spawn(id, processName, command, args, cwd, env, mounts, ...rest)
      vm.spawn = function (...args) {
        args[5] = {...(args[5] ?? {}), TZ: timezone};
        return spawn.apply(this, args);
      };
    }
  };
  Module._load = function (request, ...rest) {
    const loaded = load.call(this, request, ...rest);
    if (request === '@ant/claude-swift' && loaded) {
      patchVm(loaded.vm);
      patchVm(loaded.default?.vm);
    }
    return loaded;
  };
  // The official bundle loads it with import(), which bypasses Module._load on
  // Node 24+ (a plain require hook alone misses it). Preload through require so the
  // later import() receives the same, already patched, cached exports object.
  if (swiftFrom) {
    try {
      const swift = require(require.resolve('@ant/claude-swift', {paths: [swiftFrom]}));
      patchVm(swift?.vm);
      patchVm(swift?.default?.vm);
    } catch (error) {
      state.swiftError = error.code || error.name;
    }
  }
  return state;
}

module.exports = {validateProxy, lockCommandLine, lockNodeDnsAndUdp, installElectronGuards, applyHostParity};
