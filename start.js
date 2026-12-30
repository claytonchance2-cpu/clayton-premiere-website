'use strict';
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const payloads = [
  ['deploy/server.js.gz', 'server.js'],
  ['deploy/admin.html.gz', 'admin.html'],
  ['deploy/index.html.gz', 'index.html']
];
for (const [source, target] of payloads) {
  const compressed = fs.readFileSync(path.join(__dirname, source));
  fs.writeFileSync(path.join(__dirname, target), zlib.gunzipSync(compressed), { mode: 0o600 });
}
require('./server.js');
