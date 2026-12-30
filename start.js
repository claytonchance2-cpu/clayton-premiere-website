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
  let payload = fs.readFileSync(path.join(__dirname, source));
  // GitHub's text transport can store the gzip byte stream as base64 text.
  // Decode that representation before checking the gzip magic bytes.
  const encoded = payload.toString('utf8').replace(/\s+/g, '');
  if (encoded.length > 128 && encoded.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) {
    const decoded = Buffer.from(encoded, 'base64');
    if (decoded.length > 0) payload = decoded;
  }
  const isGzip = payload.length > 2 && payload[0] === 0x1f && payload[1] === 0x8b;
  if (!isGzip) throw new Error(`Invalid deployment payload: ${source}`);
  const contents = zlib.gunzipSync(payload);
  fs.writeFileSync(path.join(__dirname, target), contents, { mode: 0o600 });
}
require('./server.js');
