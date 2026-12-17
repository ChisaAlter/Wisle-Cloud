'use strict';

/**
 * CommonJS facade over `./git-snapshot-core.mjs` for Node 24+ desktop main-process
 * modules (zero Electron or cloud coupling; delegates directly to the pure ESM leaf).
 */
module.exports = require('./git-snapshot-core.mjs');
