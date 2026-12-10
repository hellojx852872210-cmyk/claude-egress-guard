'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

function guard() {
  const file = path.join(__dirname, 'guard-bootstrap.cjs');
  assert.ok(fs.existsSync(file), 'Missing early network guard');
  return require(file);
}

test('only an explicit credential-free loopback proxy is accepted', () => {
  const g = guard();
  assert.equal(g.validateProxy('http://127.0.0.1:17902').port, 17902);
  for (const value of ['direct://', 'http://localhost:17902', 'http://127.0.0.1',
    'http://127.0.0.1:0', 'http://user:secret@127.0.0.1:17902',
    'http://example.com:17902', 'https://127.0.0.1:17902', 'http://127.0.0.1:17902/?x=1']) {
    assert.throws(() => g.validateProxy(value));
  }
});

test('later callers cannot introduce direct/PAC routes or remove fixed rules', () => {
  const g = guard();
  const values = new Map();
  const calls = [];
  // Emulates Chromium: a leading '--' / '-' is stripped from the switch name.
  const bare = name => name.replace(/^-+/, '');
  const cli = {
    appendSwitch(name, value = '') { values.set(bare(name), value); calls.push([...arguments]); },
    removeSwitch(name) { values.delete(bare(name)); },
    getSwitchValue(name) { return values.get(name) ?? ''; },
    hasSwitch(name) { return values.has(name); },
  };
  g.lockCommandLine(cli, g.validateProxy('http://127.0.0.1:17902'));
  cli.appendSwitch('no-proxy-server');
  cli.appendSwitch('proxy-pac-url', 'https://example.invalid/proxy.pac');
  cli.appendSwitch('proxy-server', 'http://127.0.0.1:7897');
  cli.appendSwitch('proxy-bypass-list', '*');
  cli.removeSwitch('host-resolver-rules');
  cli.appendSwitch('--proxy-server', 'direct://');
  cli.appendSwitch('--no-proxy-server');
  cli.appendSwitch('-proxy-pac-url', 'https://example.invalid/p.pac');
  assert.equal(cli.hasSwitch('no-proxy-server'), false);
  assert.equal(cli.hasSwitch('proxy-pac-url'), false);
  assert.equal(cli.getSwitchValue('proxy-server'), 'http://127.0.0.1:17902');
  assert.equal(cli.getSwitchValue('proxy-bypass-list'), '<-loopback>');
  assert.match(cli.getSwitchValue('host-resolver-rules'), /MAP \* ~NOTFOUND/);
  assert.equal(cli.hasSwitch('no-sandbox'), false);
  cli.appendSwitch('unrelated-flag');
  assert.deepEqual(calls.at(-1), ['unrelated-flag']);
});

test('sessions wait for fixed proxy and new web contents keep strict WebRTC', async () => {
  const g = guard();
  assert.equal(typeof g.installElectronGuards, 'function');
  const {EventEmitter} = require('node:events');
  const app = new EventEmitter();
  const flags = new Map();
  app.commandLine = {
    appendSwitch(name, value = '') { flags.set(name, value); },
    removeSwitch(name) { flags.delete(name); },
  };
  let completeProxy;
  let fetches = 0;
  let preconnects = 0;
  const applied = [];
  const ses = {
    setProxy(config) { applied.push(config); return new Promise(resolve => { completeProxy = resolve; }); },
    async resolveProxy() { return 'PROXY 127.0.0.1:17902'; },
    async resolveHost() { throw new Error('named DNS must not reach native resolver'); },
    async fetch() { fetches++; return 'opaque response'; },
    preconnect() { preconnects++; },
  };
  const guards = g.installElectronGuards({app}, g.validateProxy('http://127.0.0.1:17902'));
  app.emit('session-created', ses);
  const fetching = ses.fetch('https://example.invalid/');
  ses.preconnect({url: 'https://example.invalid/'});
  await Promise.resolve();
  assert.equal(fetches, 0);
  assert.equal(preconnects, 0);
  completeProxy();
  assert.equal(await fetching, 'opaque response');
  await guards.ready(ses);
  assert.equal(preconnects, 1);
  await ses.setProxy({mode: 'direct'});
  assert.equal(applied.length, 1);
  assert.equal(applied[0].proxyBypassRules, '<-loopback>');
  let policy = 'default';
  const wc = {session: ses, setWebRTCIPHandlingPolicy(value) { policy = value; },
    async loadURL() { return true; }, async loadFile() { return true; }};
  app.emit('web-contents-created', {}, wc);
  wc.setWebRTCIPHandlingPolicy('default');
  assert.equal(policy, 'disable_non_proxied_udp');
  await assert.rejects(ses.resolveHost('do-not-query.example'), {code: 'ECLAUDEGUARDED_DNS'});
});

test('bridge callers can only obtain their original session after its fixed proxy is verified', async () => {
  const {EventEmitter} = require('node:events');
  const app = new EventEmitter();
  app.commandLine = {appendSwitch() {}, removeSwitch() {}};
  let appReady;
  const ready = new Promise(resolve => { appReady = resolve; });
  app.whenReady = () => ready;
  let verify, finishSetup;
  const setupStarted = new Promise(resolve => { finishSetup = resolve; });
  const bridge = {async setProxy() {}, resolveHost() {},
    resolveProxy() { finishSetup(); return new Promise(resolve => { verify = resolve; }); }};
  const other = {};
  const name = 'claude-bridge-ws';
  let opens = 0;
  const session = {fromPartition(id) { opens++; return id === name ? bridge : other; }};
  const g = guard();
  const guards = g.installElectronGuards({app, session}, g.validateProxy('http://127.0.0.1:17912'),
    assert.fail, {bridgePartition: name});
  appReady();
  await Promise.resolve();
  assert.equal(opens, 1, 'prepares the bridge before its first caller');
  assert.throws(() => session.fromPartition(name), {code: 'ECLAUDEGUARDED_PROXY_PENDING'});
  assert.equal(session.fromPartition('unrelated'), other);
  await setupStarted;
  verify('PROXY 127.0.0.1:17912');
  await guards.ready(bridge);
  assert.equal(session.fromPartition(name), bridge);
});

test('Node named DNS and UDP sends are denied while literal lookup is local', async () => {
  const g = guard();
  const {spawnSync} = require('node:child_process');
  const code = `
    const g = require(${JSON.stringify(path.join(__dirname, 'guard-bootstrap.cjs'))});
    g.lockNodeDnsAndUdp();
    const dns = require('node:dns');
    const dgram = require('node:dgram');
    (async () => {
      const result = {};
      try { await dns.promises.lookup('do-not-query.example'); } catch(e) { result.lookup = e.code; }
      try { await new dns.promises.Resolver().resolve4('do-not-query.example'); } catch(e) { result.resolver = e.code; }
      result.literal = await dns.promises.lookup('127.0.0.1');
      result.localhost = await dns.promises.lookup('localhost');
      result.localhost6 = await dns.promises.lookup('localhost', {family: 6});
      const socket = dgram.createSocket('udp4');
      try { socket.send('x', 9, '127.0.0.1'); } catch(e) { result.udp = e.code; }
      socket.close();
      console.log(JSON.stringify(result));
    })().catch(() => process.exit(2));
  `;
  const result = spawnSync(process.execPath, ['-e', code], {encoding: 'utf8', timeout: 5000});
  assert.equal(result.status, 0, result.stderr);
  const actual = JSON.parse(result.stdout);
  assert.equal(actual.lookup, 'ECLAUDEGUARDED_DNS');
  assert.equal(actual.resolver, 'ECLAUDEGUARDED_DNS');
  assert.deepEqual(actual.literal, {address: '127.0.0.1', family: 4});
  assert.deepEqual(actual.localhost, {address: '127.0.0.1', family: 4});
  assert.deepEqual(actual.localhost6, {address: '::1', family: 6});
  assert.equal(actual.udp, 'ECLAUDEGUARDED_UDP');
});

test('native Squirrel autoUpdater is never armed (it bypasses the Chromium proxy)', () => {
  const g = guard();
  const {EventEmitter} = require('node:events');
  const app = new EventEmitter();
  app.commandLine = {appendSwitch() {}, removeSwitch() {}};
  const calls = [];
  const autoUpdater = {setFeedURL(v) { calls.push(['feed', v]); }, checkForUpdates() { calls.push(['check']); },
    quitAndInstall() { calls.push(['install']); }};
  const guards = g.installElectronGuards({app, autoUpdater}, g.validateProxy('http://127.0.0.1:17902'));
  autoUpdater.setFeedURL({url: 'https://api.anthropic.com/api/desktop/darwin/update', serverType: 'json'});
  autoUpdater.checkForUpdates();
  autoUpdater.quitAndInstall();
  assert.deepEqual(calls, []);
  assert.deepEqual(guards.blocked.map(item => item.api), ['autoUpdater.setFeedURL', 'autoUpdater.checkForUpdates', 'autoUpdater.quitAndInstall']);
  assert.throws(() => { autoUpdater.checkForUpdates = () => calls.push(['bypass']); });
});

test('Node TCP is limited to loopback and local sockets', () => {
  const {spawnSync} = require('node:child_process');
  // Documentation-only TEST-NET targets: no real traffic even if the guard regresses.
  const code = `
    const g = require(${JSON.stringify(path.join(__dirname, 'guard-bootstrap.cjs'))});
    g.lockNodeDnsAndUdp();
    const net = require('node:net');
    const tls = require('node:tls');
    const outcome = (make) => new Promise(resolve => {
      let socket;
      try { socket = make(); } catch (e) { return resolve('throw:' + e.code); }
      socket.once('error', e => resolve(e.code));
      socket.once('connect', () => { socket.destroy(); resolve('connected'); });
      socket.once('secureConnect', () => { socket.destroy(); resolve('connected'); });
    });
    (async () => {
      const server = net.createServer(s => s.end()).listen(0, '127.0.0.1');
      await new Promise(r => server.once('listening', r));
      const port = server.address().port;
      const result = {
        literal: await outcome(() => net.connect({host: '192.0.2.10', port: 443})),
        literalPortHost: await outcome(() => net.connect(443, '192.0.2.10')),
        ipv6: await outcome(() => net.connect({host: '2001:db8::10', port: 443})),
        tlsLiteral: await outcome(() => tls.connect({host: '192.0.2.10', port: 443, servername: 'example.invalid'})),
        customLookup: await outcome(() => net.connect({host: 'example.invalid', port: 443,
          lookup: (h, o, cb) => cb(null, '192.0.2.10', 4)})),
        pathNull: await outcome(() => net.connect({path: null, host: '192.0.2.10', port: 443})),
        pathEmpty: await outcome(() => net.connect({path: '', host: '192.0.2.10', port: 443})),
        portString: await outcome(() => new net.Socket().connect(' 443', '192.0.2.10')),
        portHex: await outcome(() => new net.Socket().connect('0x1bb', '192.0.2.10')),
        localhostLookup: await outcome(() => net.connect({host: 'localhost', port: 443,
          lookup: (h, o, cb) => cb(null, '192.0.2.10', 4)})),
        httpsAgent: await new Promise(resolve => {
          const req = require('node:https').request({host: '192.0.2.10', port: 443});
          req.once('error', e => resolve(e.code)); req.end();
        }),
        loopback: await outcome(() => net.connect({host: '127.0.0.1', port})),
        localhost: await outcome(() => net.connect(port, 'localhost')),
      };
      server.close();
      console.log(JSON.stringify(result));
    })().catch(e => { console.error(e); process.exit(2); });
  `;
  const result = spawnSync(process.execPath, ['-e', code], {encoding: 'utf8', timeout: 8000});
  assert.equal(result.status, 0, result.stderr);
  const actual = JSON.parse(result.stdout);
  for (const key of ['literal', 'literalPortHost', 'ipv6', 'tlsLiteral', 'customLookup', 'pathNull',
    'pathEmpty', 'portString', 'portHex', 'localhostLookup', 'httpsAgent']) {
    assert.equal(actual[key], 'ECLAUDEGUARDED_TCP', key);
  }
  // Agent sandboxes may refuse loopback (EPERM); any guard error code is a failure.
  for (const key of ['loopback', 'localhost']) {
    assert.ok(['connected', 'EPERM'].includes(actual[key]), `${key}: ${actual[key]}`);
  }
});

test('utility processes start through the guard wrapper module', () => {
  // Electron drops Node CLI flags such as --require for utility processes
  // (observed 2026-10-17), so the guard wraps the module itself.
  const g = guard();
  const {EventEmitter} = require('node:events');
  const app = new EventEmitter();
  app.commandLine = {appendSwitch() {}, removeSwitch() {}};
  const forks = [];
  const utilityProcess = {fork: (modulePath, args, options) => { forks.push({modulePath, args, options}); return {pid: 1}; }};
  const wrapper = '/app.asar/.vite/build/claudeguarded-utility-preload.cjs';
  g.installElectronGuards({app, utilityProcess}, g.validateProxy('http://127.0.0.1:17902'), undefined,
    {utilityWrapper: wrapper});
  // The official bundle re-wraps fork with its own Proxy; the guard must stay underneath.
  utilityProcess.fork = new Proxy(utilityProcess.fork, {apply: (f, t, a) => f.apply(t, a)});
  utilityProcess.fork('/x/pty.js', ['--a'], {serviceName: 'pty-host', env: {KEEP: '1'}});
  utilityProcess.fork('/x/shell.js');
  assert.equal(forks[0].modulePath, wrapper);
  assert.deepEqual(forks[0].args, ['--a']);
  assert.equal(forks[0].options.serviceName, 'pty-host');
  assert.deepEqual(forks[0].options.env, {KEEP: '1', CLAUDEGUARDED_UTILITY_TARGET: '/x/pty.js',
    CLAUDEGUARDED_DENY_LOOPBACK_PORTS: process.env.CLAUDEGUARDED_DENY_LOOPBACK_PORTS ?? ''});
  assert.equal(forks[1].modulePath, wrapper);
  assert.equal(forks[1].options.env.CLAUDEGUARDED_UTILITY_TARGET, '/x/shell.js');
  assert.equal(forks[1].options.env.PATH, process.env.PATH);
});

test('the wrapper locks Node before running the target as main module', () => {
  const {spawnSync} = require('node:child_process');
  const os = require('node:os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-wrap-'));
  const target = path.join(dir, 'worker.js');
  fs.writeFileSync(target, `require('node:dns').lookup('x.example', e => console.log(JSON.stringify({
    main: require.main === module, argv1: process.argv[1], dns: e && e.code,
    leaked: process.env.CLAUDEGUARDED_UTILITY_TARGET ?? null})));`);
  const result = spawnSync(process.execPath, [path.join(__dirname, 'utility-preload.cjs'), 'x'],
    {encoding: 'utf8', timeout: 5000, env: {...process.env, CLAUDEGUARDED_UTILITY_TARGET: target}});
  fs.rmSync(dir, {recursive: true, force: true});
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), {main: true, argv1: target, dns: 'ECLAUDEGUARDED_DNS', leaked: null});
});

test('app.setProxy is pinned to the fixed proxy', async () => {
  const g = guard();
  const {EventEmitter} = require('node:events');
  const app = new EventEmitter();
  app.commandLine = {appendSwitch() {}, removeSwitch() {}};
  const applied = [];
  app.setProxy = async config => { applied.push(config); };
  g.installElectronGuards({app}, g.validateProxy('http://127.0.0.1:17902'));
  await app.setProxy({mode: 'direct'});
  assert.deepEqual(applied, [{mode: 'fixed_servers', proxyRules: 'http://127.0.0.1:17902', proxyBypassRules: '<-loopback>'}]);
});

test('the wrapper runs ESM targets after locking', () => {
  const {spawnSync} = require('node:child_process');
  const os = require('node:os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-esm-'));
  const target = path.join(dir, 'worker.mjs');
  fs.writeFileSync(target, `import dns from 'node:dns'; await new Promise(r => setTimeout(r, 1));
    dns.lookup('x.example', e => console.log(e && e.code));`);
  const result = spawnSync(process.execPath, [path.join(__dirname, 'utility-preload.cjs')],
    {encoding: 'utf8', timeout: 5000, env: {...process.env, CLAUDEGUARDED_UTILITY_TARGET: target}});
  fs.rmSync(dir, {recursive: true, force: true});
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), 'ECLAUDEGUARDED_DNS');
});

test('Host-parity patches: HostLoop, virtualization check, TZ for host and VM', () => {
  const {spawnSync} = require('node:child_process');
  const os = require('node:os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-parity-'));
  // Fake @ant/claude-swift resolvable from the probe script.
  const swift = path.join(dir, 'node_modules', '@ant', 'claude-swift');
  fs.mkdirSync(swift, {recursive: true});
  fs.writeFileSync(path.join(swift, 'index.js'), `
    const vm = {isVirtualizationSupported: () => 'entitlement_missing',
      spawn: async (...a) => ({args: a})};
    module.exports = {vm, default: {vm}};`);
  const probe = path.join(dir, 'probe.js');
  fs.writeFileSync(probe, `
    const g = require(${JSON.stringify(path.join(__dirname, 'guard-bootstrap.cjs'))});
    const state = g.applyHostParity({timezone: 'America/Chicago', swiftFrom: __dirname});
    (async () => {
      // The official bundle uses (await import('@ant/claude-swift')).default, which
      // does not pass through Module._load on Node 24+.
      const m = (await import('@ant/claude-swift')).default;
      const spawned = await m.vm.spawn('id', 'proc', 'cmd', [], '/', {A: '1'}, {}, true);
      const bare = await m.default.vm.spawn('id', 'proc', 'cmd', [], '/', undefined, {});
      console.log(JSON.stringify({
        hostLoop: globalThis.isDeveloperApprovedDevUrlOverrideEnabled === true && process.env.CLAUDE_FORCE_HOST_LOOP === '1',
        tz: process.env.TZ, virt: m.vm.isVirtualizationSupported(), virtDefault: m.default.vm.isVirtualizationSupported(),
        vmEnv: spawned.args[5], vmRest: spawned.args.slice(6), bareEnv: bare.args[5],
        ca: process.env.NODE_EXTRA_CA_CERTS ?? null, swiftPatched: state.swiftPatched}));
    })();`);
  const result = spawnSync(process.execPath, [probe], {encoding: 'utf8', timeout: 5000,
    env: {...process.env, NODE_EXTRA_CA_CERTS: ''}});
  fs.rmSync(dir, {recursive: true, force: true});
  assert.equal(result.status, 0, result.stderr);
  const actual = JSON.parse(result.stdout);
  assert.equal(actual.hostLoop, true);
  assert.equal(actual.tz, 'America/Chicago');
  assert.equal(actual.virt, 'supported');
  assert.equal(actual.virtDefault, 'supported');
  assert.deepEqual(actual.vmEnv, {A: '1', TZ: 'America/Chicago'});
  assert.deepEqual(actual.vmRest, [{}, true]);
  assert.deepEqual(actual.bareEnv, {TZ: 'America/Chicago'});
  assert.equal(actual.ca, '', 'no CA is injected');
  assert.equal(actual.swiftPatched, true);
});

test('resolveProxy waits for the fixed proxy (child proxy env is derived from it)', async () => {
  const g = guard();
  const {EventEmitter} = require('node:events');
  const app = new EventEmitter();
  app.commandLine = {appendSwitch() {}, removeSwitch() {}};
  let applied = false;
  let completeProxy;
  const ses = {
    setProxy() { return new Promise(resolve => { completeProxy = () => { applied = true; resolve(); }; }); },
    async resolveProxy() { return applied ? 'PROXY 127.0.0.1:17902' : 'DIRECT'; },
    async resolveHost() {},
  };
  g.installElectronGuards({app}, g.validateProxy('http://127.0.0.1:17902'));
  app.emit('session-created', ses);
  const early = ses.resolveProxy('https://claude.ai');
  await Promise.resolve();
  completeProxy();
  assert.equal(await early, 'PROXY 127.0.0.1:17902');
});

test('loopback exits (proxies/tunnels) are refused, other loopback stays usable', () => {
  const {spawnSync} = require('node:child_process');
  const code = `
    const g = require(${JSON.stringify(path.join(__dirname, 'guard-bootstrap.cjs'))});
    g.lockNodeDnsAndUdp();
    const net = require('node:net');
    const outcome = make => new Promise(resolve => {
      const s = make(); s.once('error', e => resolve(e.code)); s.once('connect', () => { s.destroy(); resolve('connected'); });
    });
    (async () => {
      console.log(JSON.stringify({
        upstream: await outcome(() => net.connect(17902, '127.0.0.1')),
        clash: await outcome(() => net.connect({host: '127.0.0.1', port: 7890})),
        fromEnv: await outcome(() => net.connect(13306, 'localhost')),
        other: await outcome(() => net.connect(1, '127.0.0.1')),
      }));
    })();`;
  const result = spawnSync(process.execPath, ['-e', code], {encoding: 'utf8', timeout: 5000,
    env: {...process.env, CLAUDEGUARDED_DENY_LOOPBACK_PORTS: '13306,4318,17902'}});
  assert.equal(result.status, 0, result.stderr);
  const actual = JSON.parse(result.stdout);
  assert.equal(actual.upstream, 'ECLAUDEGUARDED_TCP');
  assert.equal(actual.clash, 'ECLAUDEGUARDED_TCP');
  assert.equal(actual.fromEnv, 'ECLAUDEGUARDED_TCP');
  assert.notEqual(actual.other, 'ECLAUDEGUARDED_TCP');
});

test('worker_threads run their code only after the same locks (file, eval, nested)', () => {
  const {spawnSync} = require('node:child_process');
  const os = require('node:os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-worker-'));
  const file = path.join(dir, 'w.js');
  fs.writeFileSync(file, `const {parentPort, workerData, Worker} = require('node:worker_threads');
    require('node:dns').lookup('x.example', e => {
      if (workerData && workerData.nest) {
        const inner = new Worker('require("node:dns").lookup("y.example", e => require("node:worker_threads").parentPort.postMessage(e && e.code))', {eval: true});
        inner.once('message', nested => parentPort.postMessage({dns: e && e.code, data: workerData.nest, nested}));
      } else parentPort.postMessage({dns: e && e.code});
    });`);
  const code = `
    require(${JSON.stringify(path.join(__dirname, 'guard-bootstrap.cjs'))}).lockNodeDnsAndUdp();
    const {Worker} = require('node:worker_threads');
    const once = w => new Promise((res, rej) => { w.once('message', res); w.once('error', e => res('error:' + (e.code || e.message))); });
    (async () => {
      const fileResult = await once(new Worker(${JSON.stringify(file)}, {workerData: {nest: 'ok'}}));
      const evalResult = await once(new Worker('require("node:dns").lookup("z.example", e => require("node:worker_threads").parentPort.postMessage(e && e.code))', {eval: true}));
      let dataUrl;
      try { new Worker(new URL('data:text/javascript,1')); dataUrl = 'created'; } catch (e) { dataUrl = e.code; }
      console.log(JSON.stringify({fileResult, evalResult, dataUrl}));
    })();`;
  const result = spawnSync(process.execPath, ['-e', code], {encoding: 'utf8', timeout: 8000});
  fs.rmSync(dir, {recursive: true, force: true});
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), {
    fileResult: {dns: 'ECLAUDEGUARDED_DNS', data: 'ok', nested: 'ECLAUDEGUARDED_DNS'},
    evalResult: 'ECLAUDEGUARDED_DNS', dataUrl: 'ECLAUDEGUARDED_WORKER'});
});

test('workers keep entry semantics, lock before caller preloads, keep deny-list env', () => {
  const {spawnSync} = require('node:child_process');
  const os = require('node:os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-worker2-'));
  fs.writeFileSync(path.join(dir, 'cjs.js'), `const {parentPort} = require('node:worker_threads');
    parentPort.postMessage({main: require.main === module, preload: globalThis.__preload ?? null,
      ports: process.env.CLAUDEGUARDED_DENY_LOOPBACK_PORTS});`);
  fs.writeFileSync(path.join(dir, 'pre.js'), `require('node:dns').lookup('p.example', e => {});
    globalThis.__preload = (() => { try { require('node:dgram').createSocket('udp4').send('x', 9, '127.0.0.1'); return 'sent'; }
      catch (e) { return e.code; } })();`);
  const esm = path.join(dir, 'esm');
  fs.mkdirSync(esm);
  fs.writeFileSync(path.join(esm, 'package.json'), '{"type":"module"}');
  fs.writeFileSync(path.join(esm, 'w.js'), `import {parentPort} from 'node:worker_threads';
    import dns from 'node:dns';
    await new Promise(r => setTimeout(r, 1));
    dns.lookup('e.example', e => parentPort.postMessage(e && e.code));`);
  const code = `
    require(${JSON.stringify(path.join(__dirname, 'guard-bootstrap.cjs'))}).lockNodeDnsAndUdp();
    const {Worker} = require('node:worker_threads');
    const once = w => new Promise(res => { w.once('message', res); w.once('error', e => res('error:' + (e.code || e.message))); });
    (async () => {
      const cjs = await once(new Worker(${JSON.stringify(path.join(dir, 'cjs.js'))}, {
        execArgv: ['--require', ${JSON.stringify(path.join(dir, 'pre.js'))}],
        env: {CLAUDEGUARDED_DENY_LOOPBACK_PORTS: ''}}));
      const esmResult = await once(new Worker(${JSON.stringify(path.join(esm, 'w.js'))}));
      let importFlag;
      try { new Worker(${JSON.stringify(path.join(dir, 'cjs.js'))}, {execArgv: ['--import', 'x']}); importFlag = 'created'; }
      catch (e) { importFlag = e.code; }
      console.log(JSON.stringify({cjs, esmResult, importFlag}));
    })();`;
  const result = spawnSync(process.execPath, ['-e', code], {encoding: 'utf8', timeout: 8000,
    env: {...process.env, CLAUDEGUARDED_DENY_LOOPBACK_PORTS: '13456'}});
  fs.rmSync(dir, {recursive: true, force: true});
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), {
    cjs: {main: true, preload: 'ECLAUDEGUARDED_UDP', ports: '13456'},
    esmResult: 'ECLAUDEGUARDED_DNS', importFlag: 'ECLAUDEGUARDED_WORKER'});
});

test('worker option aliases cannot smuggle loaders; --require keeps Node resolution', () => {
  const {spawnSync} = require('node:child_process');
  const os = require('node:os');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cg-worker3-'));
  fs.writeFileSync(path.join(dir, 'w.js'), `require('node:worker_threads').parentPort.postMessage(globalThis.__pre ?? 'none');`);
  fs.writeFileSync(path.join(dir, 'pre.js'), `globalThis.__pre = 'relative';`);
  const code = `
    require(${JSON.stringify(path.join(__dirname, 'guard-bootstrap.cjs'))}).lockNodeDnsAndUdp();
    const {Worker} = require('node:worker_threads');
    process.chdir(${JSON.stringify(dir)});
    const once = w => new Promise(res => { w.once('message', res); w.once('error', e => res('error:' + (e.code || e.message))); });
    const make = execArgv => { try { return once(new Worker('./w.js', {execArgv})); } catch (e) { return Promise.resolve(e.code); } };
    (async () => {
      console.log(JSON.stringify({
        underscoreLoader: await make(['--experimental_loader=./x.mjs']),
        upperImport: await make(['--IMPORT', './x.mjs']),
        inspect: await make(['--inspect-brk']),
        builtin: await make(['--require', 'node:fs']),
        relative: await make(['-r', './pre.js']),
      }));
    })();`;
  const result = spawnSync(process.execPath, ['-e', code], {encoding: 'utf8', timeout: 8000});
  fs.rmSync(dir, {recursive: true, force: true});
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), {underscoreLoader: 'ECLAUDEGUARDED_WORKER', upperImport: 'ECLAUDEGUARDED_WORKER',
    inspect: 'ECLAUDEGUARDED_WORKER', builtin: 'none', relative: 'relative'});
});

test('utility processes keep the loopback deny list even with a caller env', () => {
  const g = guard();
  const {EventEmitter} = require('node:events');
  const app = new EventEmitter();
  app.commandLine = {appendSwitch() {}, removeSwitch() {}};
  const forks = [];
  const utilityProcess = {fork: (m, a, o) => { forks.push(o); return {pid: 1}; }};
  const saved = process.env.CLAUDEGUARDED_DENY_LOOPBACK_PORTS;
  process.env.CLAUDEGUARDED_DENY_LOOPBACK_PORTS = '13456';
  try {
    g.installElectronGuards({app, utilityProcess}, g.validateProxy('http://127.0.0.1:17902'), undefined,
      {utilityWrapper: '/w.cjs'});
    utilityProcess.fork('/x.js', [], {env: {ONLY: '1'}});
  } finally {
    if (saved === undefined) delete process.env.CLAUDEGUARDED_DENY_LOOPBACK_PORTS; else process.env.CLAUDEGUARDED_DENY_LOOPBACK_PORTS = saved;
  }
  assert.equal(forks[0].env.CLAUDEGUARDED_DENY_LOOPBACK_PORTS, '13456');
  assert.equal(forks[0].env.ONLY, '1');
});

test('mDNS stays disabled whatever later code appends to disable-features', () => {
  const g = guard();
  const values = new Map();
  const cli = {appendSwitch(name, value = '') { values.set(name.replace(/^-+/, ''), value); },
    removeSwitch(name) { values.delete(name); }, getSwitchValue: name => values.get(name) ?? ''};
  g.lockCommandLine(cli, g.validateProxy('http://127.0.0.1:17902'));
  assert.ok(cli.getSwitchValue('disable-features').split(',').includes('WebRtcHideLocalIpsWithMdns'));
  cli.appendSwitch('disable-features', 'ConnectionAllowlists');
  assert.deepEqual(cli.getSwitchValue('disable-features').split(','), ['ConnectionAllowlists', 'WebRtcHideLocalIpsWithMdns']);
});

test('NODE_OPTIONS never reaches utility processes or workers', () => {
  const g = guard();
  const {EventEmitter} = require('node:events');
  const app = new EventEmitter();
  app.commandLine = {appendSwitch() {}, removeSwitch() {}};
  const forks = [];
  const utilityProcess = {fork: (m, a, o) => { forks.push(o); return {pid: 1}; }};
  g.installElectronGuards({app, utilityProcess}, g.validateProxy('http://127.0.0.1:17902'), undefined, {utilityWrapper: '/w.cjs'});
  utilityProcess.fork('/x.js', [], {env: {NODE_OPTIONS: '--require /evil.js', KEEP: '1'}});
  assert.equal(forks[0].env.NODE_OPTIONS, undefined);
  assert.equal(forks[0].env.KEEP, '1');
});
