// End-to-end tests for https mode: a real ferry, a second client, and a recording TCP relay in between
// standing in for anything on the network that watches traffic. Run with `npm test` (node:test, no dependencies).

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const net = require('node:net');
const tls = require('node:tls');
const http = require('node:http');
const https = require('node:https');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const SERVER = path.join(__dirname, '..', 'server.js');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ferry-https-'));
const home = path.join(tmp, 'home');
const procs = [];

test.after(() => {
  for (const p of procs) p.kill();
  fs.rmSync(tmp, { recursive: true, force: true });
});

const PORT = 20000 + Math.floor(Math.random() * 20000);

function ferry() {
  const p = spawn(process.execPath, [SERVER], { env: { ...process.env, PORT, FERRY_HOME: home, UPLOAD_DIR: path.join(tmp, 'up') } });
  procs.push(p);
  let out = '';
  return new Promise((resolve, reject) => {
    p.stdout.on('data', d => {
      out += d;
      if (out.includes('Files are stored')) resolve({ p, out, fingerprint: out.match(/fingerprint:\s+([0-9A-F ]+)\n/)[1].trim() });
    });
    p.on('exit', code => reject(new Error(`ferry exited ${code}: ${out}`)));
  });
}

function relay(to) {
  const seen = [];
  const server = net.createServer(c => {
    const u = net.connect(to, '127.0.0.1');
    c.on('data', d => { seen.push(d); u.write(d); });
    u.on('data', d => { seen.push(d); c.write(d); });
    c.on('end', () => u.end());
    u.on('end', () => c.end());
    c.on('error', () => u.destroy());
    u.on('error', () => c.destroy());
  });
  server.listen(0);
  procs.push({ kill: () => server.close() });
  return new Promise(r => server.on('listening', () => r({ port: server.address().port, bytes: () => Buffer.concat(seen) })));
}

// the second client trusts exactly ferry's certificate, as a browser does after you accept it
function request(port, pathname, { method = 'GET', body, ca } = {}) {
  return new Promise((resolve, reject) => {
    const r = https.request({ host: 'localhost', port, path: pathname, method, ca }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, buf: Buffer.concat(chunks) }));
    });
    r.on('error', reject);
    r.end(body);
  });
}

test('https mode', async t => {
  const first = await ferry();
  const ca = fs.readFileSync(path.join(home, 'tls', 'cert.pem'));
  const wire = await relay(PORT);

  await t.test('the certificate is valid for localhost and every LAN address, and self-signed', () => {
    const x = new crypto.X509Certificate(ca);
    assert.ok(x.verify(x.publicKey));
    assert.ok(x.checkHost('localhost'));
    assert.ok(x.checkIP('127.0.0.1'));
    for (const i of Object.values(os.networkInterfaces()).flat()) {
      if (i && i.family === 'IPv4' && !i.internal) assert.ok(x.checkIP(i.address), i.address);
    }
    const days = (new Date(x.validTo) - Date.now()) / 864e5;
    assert.ok(days > 300 && days < 398, `valid for ${days} days`);
  });

  await t.test('a client sees the fingerprint the terminal printed', async () => {
    const seen = await new Promise((resolve, reject) => {
      const s = tls.connect({ host: '127.0.0.1', port: wire.port, rejectUnauthorized: false }, () => {
        resolve(s.getPeerCertificate().fingerprint256);
        s.end();
      });
      s.on('error', reject);
    });
    assert.equal(seen.replace(/:/g, ' '), first.fingerprint);
  });

  const secret = Buffer.from('TOPSECRET quarterly numbers');
  const big = crypto.randomBytes(3 * 1024 * 1024 + 17);

  await t.test('upload, list, download and folder zip work through the relay', async () => {
    const up = await request(wire.port, '/api/upload?name=salary-secret.txt&by=Laptop-B&cid=b1', { method: 'POST', body: secret, ca });
    assert.equal(up.status, 200);
    const { id } = JSON.parse(up.buf);

    assert.equal(JSON.parse((await request(wire.port, '/api/files', { ca })).buf)[0].name, 'salary-secret.txt');
    assert.deepEqual((await request(wire.port, `/f/${id}?dl`, { ca })).buf, secret);

    for (const [p, data] of [['Trip/big.bin', big], ['Trip/notes/a.txt', secret]]) {
      const r = await request(wire.port, `/api/upload?name=${path.basename(p)}&by=Laptop-B&cid=b1&folder=trip1&path=${encodeURIComponent(p)}`, { method: 'POST', body: data, ca });
      assert.equal(r.status, 200);
    }
    const zip = await request(wire.port, '/zip/trip1', { ca });
    assert.equal(Number(zip.headers['content-length']), zip.buf.length);
    assert.ok(zip.buf.includes(big));
  });

  await t.test('the relay saw only TLS: no contents, names, users or paths', () => {
    const seen = wire.bytes();
    assert.ok(seen.length > 2 * big.length);
    assert.equal(seen[0], 0x16, 'starts with a TLS handshake');
    for (const needle of ['TOPSECRET', 'salary', 'Laptop-B', 'Trip', 'big.bin', '/api/upload', 'HTTP/1.1']) {
      assert.equal(seen.includes(needle), false, `relay saw "${needle}"`);
    }
    assert.equal(seen.includes(big.subarray(1000, 1064)), false);
  });

  await t.test('plain http on the same port redirects to https', async () => {
    const res = await new Promise((resolve, reject) => {
      http.get({ host: '127.0.0.1', port: PORT, path: '/api/files', headers: { Host: `192.168.1.5:${PORT}` } }, resolve).on('error', reject);
    });
    assert.equal(res.statusCode, 301);
    assert.equal(res.headers.location, `https://192.168.1.5:${PORT}/api/files`);
  });

  await t.test('the certificate and fingerprint stay the same after a restart', async () => {
    first.p.kill();
    await new Promise(r => first.p.on('exit', r));
    const again = await ferry();
    assert.equal(again.fingerprint, first.fingerprint);
    assert.doesNotMatch(again.out, /New certificate/);
  });
});
