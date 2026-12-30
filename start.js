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
  const payload = fs.readFileSync(path.join(__dirname, source));
  const isGzip = payload.length > 2 && payload[0] === 0x1f && payload[1] === 0x8b;
  const contents = isGzip ? zlib.gunzipSync(payload) : payload;
  fs.writeFileSync(path.join(__dirname, target), contents, { mode: 0o600 });
}
require('./server.js');
