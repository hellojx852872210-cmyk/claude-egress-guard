'use strict';

// Production entry of the guarded clone (package.json main). The launcher must
// pass --proxy-server=http://127.0.0.1:<port>; without it the app refuses to
// start instead of falling back to a direct connection.
const path = require('node:path');

if (process.env.CLAUDEGUARDED_DIAGNOSTIC_CONFIG) {
  require('./claudeguarded-diagnostic.cjs');
  return;
}

const electron = require('electron');
const guard = require('./guard-bootstrap.cjs');
const {app} = electron;

function refuse(reason) {
  try { process.stderr.write(`Claude Guarded: refusing to start: ${reason}\n`); } catch {}
  process.exit(78);
}

let proxy;
try {
  proxy = guard.validateProxy(app.commandLine.getSwitchValue('proxy-server'));
} catch {
  refuse('a fixed 127.0.0.1 HTTP proxy is required');
}
// Keep logs apart from the original package's (same isolated HOME, same app name).
app.setAppLogsPath(path.join(require('node:os').homedir(), 'Library', 'Logs', 'Claude Guarded'));
const timezone = /^[A-Za-z_]+\/[A-Za-z_]+$/.test(process.env.CLAUDEGUARDED_TIMEZONE ?? '') ?
  process.env.CLAUDEGUARDED_TIMEZONE : undefined;

try {
  guard.installElectronGuards(electron, proxy, () => app.exit(78),
    {utilityWrapper: path.join(__dirname, 'claudeguarded-utility-preload.cjs'),
      // Only the primary instance (relay port 17912 in the example config) uses the bridge partition.
      bridgePartition: proxy.port === 17912 ? 'claude-bridge-ws' : undefined});
  guard.lockNodeDnsAndUdp();
  guard.applyHostParity({timezone, swiftFrom: __dirname});
} catch (error) {
  refuse(`guard setup failed (${error.code || error.name})`);
}

// Coexistence with /Applications/Claude.app: keep the system claude:// handler
// and login items untouched.
for (const name of ['setAsDefaultProtocolClient', 'removeAsDefaultProtocolClient']) {
  Object.defineProperty(app, name, {configurable: false, writable: false, value: () => false});
}
Object.defineProperty(app, 'setLoginItemSettings', {configurable: false, writable: false, value: () => {}});

// External links: while the guard locks them it sets BROWSER to a handoff script
// that asks the guard to open http(s) links in the dedicated pinned-exit browser.
if (process.env.BROWSER) {
  const {execFile} = require('node:child_process');
  const handoff = process.env.BROWSER;
  Object.defineProperty(electron.shell, 'openExternal', {configurable: false, writable: false,
    value: url => new Promise((resolve, reject) => {
      execFile(handoff, [String(url)], {timeout: 10000}, error => (error ? reject(error) : resolve()));
    })});
}

require('./index.pre.js');
