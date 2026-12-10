'use strict';

// Forked in place of every utilityProcess module (see lockUtilityProcesses):
// lock Node DNS/UDP/TCP first, then run the real module as the main module.
const target = process.env.CLAUDEGUARDED_UTILITY_TARGET;
delete process.env.CLAUDEGUARDED_UTILITY_TARGET;
require('./guard-bootstrap.cjs').lockNodeDnsAndUdp();
const markerDir = process.env.CLAUDEGUARDED_UTILITY_MARKER_DIR;
if (markerDir) {
  require('node:fs').writeFileSync(require('node:path').join(markerDir, `utility-${process.pid}.json`),
    JSON.stringify({pid: process.pid, node_locked: true}), {mode: 0o600});
}
if (!target) process.exit(70);
process.argv[1] = target;
if (target.endsWith('.mjs')) {
  // ESM (possibly with top-level await) cannot be required on every Node version.
  import(require('node:url').pathToFileURL(target).href).catch(error => {
    console.error(error);
    process.exit(70);
  });
} else {
  require('node:module')._load(target, null, true);
}
