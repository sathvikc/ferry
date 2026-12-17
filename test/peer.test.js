// End-to-end tests for peer mode: two real ferry processes with a recording TCP relay between them,
// standing in for anything on the network that watches traffic. Run with `npm test` (node:test, no dependencies).

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const net = require('node:net');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { Encoder, Decoder, frames } = require('../peer');

const SERVER = path.join(__dirname, '..', 'server.js');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ferry-test-'));
const procs = [];

test.after(() => {
  for (const p of procs) p.kill();
  fs.rmSync(tmp, { recursive: true, force: true });
});

let nextPort = 20000 + Math.floor(Math.random() * 20000);
const port = () => nextPort++;

// starts a ferry and resolves once its stdout shows `ready`; `answer` is typed at the code prompt
function ferry({ name, args, answer = 'yes', ready }) {
  const home = path.join(tmp, name);
  const p = spawn(process.execPath, [SERVER, ...args], {
    env: { ...process.env, FERRY_HOME: home, UPLOAD_DIR: path.join(home, 'up') },
  });
  procs.push(p);
  let out = '';
  return new Promise((resolve, reject) => {
    const check = () => {
      if (out.includes('Do they match?') && !p.answered) { p.answered = true; p.stdin.end(`${answer}\n`); }
      if (out.includes(ready)) resolve({ p, get out() { return out; } });
    };
    p.stdout.on('data', d => { out += d; check(); });
    p.stderr.on('data', d => { out += d; check(); });
    p.on('exit', code => reject(Object.assign(new Error(`${name} exited ${code}: ${out}`), { out })));
  });
}

// passive relay that records both directions; `tamper` flips one byte of host-to-client traffic once armed
function relay(to) {
  const seen = [];
  const r = { port: port(), tamper: false, bytes: () => Buffer.concat(seen) };
  const server = net.createServer(c => {
    const u = net.connect(to, '127.0.0.1');
    c.on('data', d => { seen.push(d); u.write(d); });
    u.on('data', d => {
      seen.push(d);
      if (r.tamper && d.length > 40) { d = Buffer.from(d); d[d.length - 20] ^= 1; r.tamper = false; }
      c.write(d);
    });
    c.on('end', () => u.end());
    u.on('end', () => c.end());
    c.on('error', () => u.destroy());
    u.on('error', () => c.destroy());
  });
  server.listen(r.port);
  procs.push({ kill: () => server.close() });
  return r;
}

// node:http, because fetch will not send a custom Host header
function raw(port, pathname, { method = 'GET', headers = {} } = {}) {
  return new Promise((resolve, reject) => {
    const r = require('node:http').request({ host: '127.0.0.1', port, path: pathname, method, headers }, res => { res.resume(); resolve(res.statusCode); });
    r.on('error', reject);
    r.end(method === 'POST' ? 'x' : undefined);
  });
}

async function http(base, pathname, { method = 'GET', body, headers } = {}) {
  const res = await fetch(base + pathname, { method, body, headers });
  return { status: res.status, headers: res.headers, buf: Buffer.from(await res.arrayBuffer()) };
}

test('Encoder and Decoder round-trip and reject tampering or truncation', async () => {
  const key = crypto.randomBytes(32);
  const enc = new Encoder(key);
  const chunks = [];
  enc.on('data', c => chunks.push(c));
  enc.header({ hello: 1 });
  enc.end(Buffer.from('payload'));
  await new Promise(r => enc.on('end', r));
  const wire = Buffer.concat(chunks);

  const read = async buf => {
    const dec = new Decoder(key);
    dec.end(buf);
    const out = [];
    for await (const f of frames(dec)) out.push(f.payload.toString());
    return out;
  };

  assert.deepEqual(await read(wire), ['{"hello":1}', 'payload']);

  const flipped = Buffer.from(wire);
  flipped[10] ^= 1;
  await assert.rejects(read(flipped));
  await assert.rejects(read(wire.subarray(0, wire.length - 21))); // end frame dropped
});

test('two ferries share files with only ciphertext on the wire', async t => {
  const aPort = port();
  const bPort = port();
  const a = await ferry({ name: 'a', args: ['--port', aPort, '--password', 'hunter2'], ready: 'Files are stored' });
  const wire = relay(aPort);
  const b = await ferry({ name: 'b', args: ['--port', bPort, '--peer', `127.0.0.1:${wire.port}`, '--password', 'hunter2'], ready: 'Open on this machine' });
  const B = `http://localhost:${bPort}`;

  await t.test('both terminals show the same code', () => {
    const codeA = a.out.match(/New peer connected .* Code: (\S+)/)[1];
    const codeB = b.out.match(/First connection to .* Code: (\S+)/)[1];
    assert.equal(codeA, codeB);
  });

  const secret = Buffer.from('TOPSECRET quarterly numbers');
  const big = crypto.randomBytes(3 * 1024 * 1024 + 17);

  await t.test('upload, list and download through B', async () => {
    const up = await http(B, '/api/upload?name=salary-secret.txt&by=Laptop-B&cid=b1', { method: 'POST', body: secret, headers: { 'Content-Type': 'text/plain' } });
    assert.equal(up.status, 200);
    const { id } = JSON.parse(up.buf);

    const list = JSON.parse((await http(B, '/api/files')).buf);
    assert.equal(list[0].name, 'salary-secret.txt');

    const dl = await http(B, `/f/${id}?dl`);
    assert.equal(dl.status, 200);
    assert.deepEqual(dl.buf, secret);
    assert.match(dl.headers.get('content-disposition'), /salary-secret\.txt/);
  });

  await t.test('folder zip streams through with its exact length', async () => {
    for (const [p, data] of [['Trip/big.bin', big], ['Trip/notes/a.txt', secret]]) {
      const r = await http(B, `/api/upload?name=${path.basename(p)}&by=Laptop-B&cid=b1&folder=trip1&path=${encodeURIComponent(p)}`, { method: 'POST', body: data });
      assert.equal(r.status, 200);
    }
    const zip = await http(B, '/zip/trip1');
    assert.equal(zip.status, 200);
    assert.equal(Number(zip.headers.get('content-length')), zip.buf.length);
    assert.equal(zip.buf.readUInt32LE(0), 0x04034b50);
    assert.ok(zip.buf.includes(big), 'zip holds the big file intact');
  });

  await t.test('live events reach B', async () => {
    const ac = new AbortController();
    const res = await fetch(`${B}/api/events?cid=b2&name=Laptop-B`, { signal: ac.signal });
    const reader = res.body.getReader();
    let text = '';
    while (!text.includes('event: presence')) text += Buffer.from((await reader.read()).value).toString();
    ac.abort();
    assert.match(text, /salary-secret\.txt/);
  });

  await t.test('the relay never saw file contents, names or who uploaded', () => {
    const seen = wire.bytes();
    assert.ok(seen.length > 2 * big.length, 'the traffic really went through the relay');
    for (const needle of ['TOPSECRET', 'salary', 'Laptop-B', 'Trip', 'big.bin', '/api/upload']) {
      assert.equal(seen.includes(needle), false, `relay saw "${needle}"`);
    }
    assert.equal(seen.includes(big.subarray(1000, 1064)), false, 'relay saw file bytes');
  });

  await t.test('a tampered response fails instead of arriving altered', async () => {
    const id = JSON.parse((await http(B, '/api/files')).buf).find(f => f.name === 'big.bin').id;
    wire.tamper = true;
    await assert.rejects(http(B, `/f/${id}`));
  });

  await t.test('B only answers its own machine', async () => {
    assert.equal(await raw(bPort, '/api/files', { headers: { Host: 'evil.example' } }), 403);
    assert.equal(await raw(bPort, '/api/upload?name=x', { method: 'POST', headers: { Host: `localhost:${bPort}`, Origin: 'http://evil.example' } }), 403);
    assert.equal(await raw(bPort, '/api/files', { headers: { Host: `localhost:${bPort}` } }), 200);
  });

  await t.test('with a password, A refuses plain access from other machines', async t2 => {
    const lan = Object.values(os.networkInterfaces()).flat().find(i => i && i.family === 'IPv4' && !i.internal);
    if (!lan) return t2.skip('no LAN address on this machine');
    assert.equal((await http(`http://${lan.address}:${aPort}`, '/api/files')).status, 403);
  });

  await t.test('A restarting does not break B', async () => {
    a.p.kill();
    await new Promise(r => a.p.on('exit', r));
    await ferry({ name: 'a', args: ['--port', aPort, '--password', 'hunter2'], ready: 'Files are stored' });
    const list = await http(B, '/api/files');
    assert.equal(list.status, 200);
    assert.ok(JSON.parse(list.buf).some(f => f.name === 'salary-secret.txt'));
  });
});

test('a wrong password is refused at startup', async () => {
  const aPort = port();
  await ferry({ name: 'pw-a', args: ['--port', aPort, '--password', 'right'], ready: 'Files are stored' });
  await assert.rejects(
    ferry({ name: 'pw-b', args: ['--port', port(), '--peer', `127.0.0.1:${aPort}`, '--password', 'wrong'], ready: 'Open on this machine' }),
    /password is wrong or missing/,
  );
});

test('not confirming the code sends nothing', async () => {
  const aPort = port();
  await ferry({ name: 'no-a', args: ['--port', aPort], ready: 'Files are stored' });
  await assert.rejects(
    ferry({ name: 'no-b', args: ['--port', port(), '--peer', `127.0.0.1:${aPort}`], answer: 'no', ready: 'Open on this machine' }),
    /codes not confirmed/,
  );
});

test('B refuses a host whose key changed', async () => {
  const aPort = port();
  const first = await ferry({ name: 'pin-a', args: ['--port', aPort], ready: 'Files are stored' });
  const b = await ferry({ name: 'pin-b', args: ['--port', port(), '--peer', `127.0.0.1:${aPort}`], ready: 'Open on this machine' });
  b.p.kill();
  first.p.kill();
  await new Promise(r => first.p.on('exit', r));

  // same address, new identity: what an impersonator would look like
  await ferry({ name: 'pin-a2', args: ['--port', aPort], ready: 'Files are stored' });
  await assert.rejects(
    ferry({ name: 'pin-b', args: ['--port', port(), '--peer', `127.0.0.1:${aPort}`], ready: 'Open on this machine' }),
    /different key than last time/,
  );
});

test('without a password the plain site still works for every device', async () => {
  const aPort = port();
  await ferry({ name: 'open-a', args: ['--port', aPort], ready: 'Files are stored' });
  const A = `http://127.0.0.1:${aPort}`;
  assert.equal((await http(A, '/')).status, 200);
  assert.equal((await http(A, '/api/upload?name=hi.txt', { method: 'POST', body: 'hi' })).status, 200);
  const lan = Object.values(os.networkInterfaces()).flat().find(i => i && i.family === 'IPv4' && !i.internal);
  if (lan) assert.equal((await http(`http://${lan.address}:${aPort}`, '/api/files')).status, 200);
});
