// Peer mode: two ferry servers talk to each other over an encrypted channel, so nothing between them sees files or names.
// Each browser only talks to the ferry on its own machine (localhost); the ferry on B forwards every request to the ferry on A.
// Zero dependencies: X25519, HKDF, scrypt and AES-256-GCM all come from node:crypto.

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const readline = require('node:readline');
const { Transform } = require('node:stream');

// ---------- identity and known peers ----------

// FERRY_HOME keeps this machine's long-term key and the peers it has seen (default ~/.ferry)
const HOME = path.resolve(process.env.FERRY_HOME || path.join(os.homedir(), '.ferry'));
const IDENTITY = path.join(HOME, 'identity.json');
const PEERS = path.join(HOME, 'peers.json');

const b64 = buf => Buffer.from(buf).toString('base64url');
const unb64 = s => Buffer.from(String(s || ''), 'base64url');

const rawPublic = key => unb64(key.export({ format: 'jwk' }).x);
const importPublic = raw => crypto.createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: b64(raw) }, format: 'jwk' });
const dh = (privateKey, publicRaw) => crypto.diffieHellman({ privateKey, publicKey: importPublic(publicRaw) });
const sha256 = (...parts) => crypto.createHash('sha256').update(Buffer.concat(parts.map(p => Buffer.from(p)))).digest();

function loadIdentity() {
  fs.mkdirSync(HOME, { recursive: true, mode: 0o700 });
  try {
    const jwk = JSON.parse(fs.readFileSync(IDENTITY, 'utf8'));
    return { privateKey: crypto.createPrivateKey({ key: jwk, format: 'jwk' }), pub: unb64(jwk.x) };
  } catch {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
    fs.writeFileSync(IDENTITY, JSON.stringify(privateKey.export({ format: 'jwk' })), { mode: 0o600 });
    return { privateKey, pub: rawPublic(publicKey) };
  }
}

const readPeers = () => { try { return JSON.parse(fs.readFileSync(PEERS, 'utf8')); } catch { return {}; } };
const writePeers = peers => fs.writeFileSync(PEERS, JSON.stringify(peers, null, 1), { mode: 0o600 });

// the code both terminals print: it depends only on the two long-term keys, so it is the same on both sides
// unless something in between swapped a key, and it stays the same for this pair of machines
function shortCode(a, b) {
  const [x, y] = [a, b].sort(Buffer.compare);
  return sha256('ferry code v1', x, y).toString('hex').slice(0, 8).toUpperCase().replace(/^(.{4})/, '$1-');
}

// ---------- key schedule ----------

const hkdf = (ikm, salt, info) => Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, 32));

// the password only feeds the traffic keys, never the handshake reply, so a stranger who connects
// gets nothing to guess it against offline; scrypt makes each guess slow anyway
function passwordKey(password, hostPub) {
  if (!password) return Buffer.alloc(32);
  return crypto.scryptSync(password, sha256('ferry password v1', hostPub), 32, { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
}

// three DH results: ephemeral-ephemeral (fresh per session), and one per long-term key, so each side
// can only finish the handshake if it really holds the long-term key the other side expects
function sessionKeys({ dh1, dh2, dh3, transcript, pwKey }) {
  const master = hkdf(Buffer.concat([dh1, dh2, dh3]), transcript, 'ferry master v1');
  return {
    confirm: crypto.createHmac('sha256', master).update('ferry host confirm v1').digest(),
    traffic: hkdf(master, pwKey, 'ferry traffic v1'),
  };
}

// every request is its own stream with its own pair of keys, so nonces are simple counters
const streamKey = (traffic, streamId, dir) => hkdf(traffic, streamId, `ferry stream ${dir} v1`);

// ---------- framing ----------
// wire frame: [u32 plaintext length][ciphertext][16-byte GCM tag]; plaintext starts with a type byte
// type 0 = header JSON, 1 = data, 2 = end. The end frame means a cut-off stream is never mistaken for a complete one.

const HEAD = 0;
const DATA = 1;
const END = 2;
const MAX_CHUNK = 256 * 1024;

const nonce = n => {
  const iv = Buffer.alloc(12);
  iv.writeBigUInt64BE(BigInt(n), 4);
  return iv;
};

class Encoder extends Transform {
  constructor(key) {
    super();
    this.key = key;
    this.n = 0;
  }

  frame(type, payload = Buffer.alloc(0)) {
    const plain = Buffer.concat([Buffer.from([type]), payload]);
    const c = crypto.createCipheriv('aes-256-gcm', this.key, nonce(this.n++));
    const len = Buffer.alloc(4);
    len.writeUInt32BE(plain.length);
    this.push(Buffer.concat([len, c.update(plain), c.final(), c.getAuthTag()]));
  }

  header(obj) { this.frame(HEAD, Buffer.from(JSON.stringify(obj))); }

  _transform(chunk, _enc, done) {
    for (let i = 0; i < chunk.length; i += MAX_CHUNK) this.frame(DATA, chunk.subarray(i, i + MAX_CHUNK));
    done();
  }

  _flush(done) {
    this.frame(END);
    done();
  }
}

// emits { type, payload } objects; any tampering, reordering or wrong key fails the GCM check and errors the stream
class Decoder extends Transform {
  constructor(key) {
    super({ readableObjectMode: true });
    this.key = key;
    this.n = 0;
    this.buf = Buffer.alloc(0);
    this.ended = false;
  }

  _transform(chunk, _enc, done) {
    this.buf = Buffer.concat([this.buf, chunk]);
    try {
      while (this.buf.length >= 4) {
        const len = this.buf.readUInt32BE(0);
        if (len < 1 || len > MAX_CHUNK + 1) throw new Error('bad frame');
        if (this.buf.length < 4 + len + 16) break;

        const d = crypto.createDecipheriv('aes-256-gcm', this.key, nonce(this.n++));
        d.setAuthTag(this.buf.subarray(4 + len, 4 + len + 16));
        const plain = Buffer.concat([d.update(this.buf.subarray(4, 4 + len)), d.final()]);
        this.buf = this.buf.subarray(4 + len + 16);

        if (this.ended) throw new Error('data after end');
        if (plain[0] === END) this.ended = true;
        this.push({ type: plain[0], payload: plain.subarray(1) });
      }
      done();
    } catch (err) {
      done(err);
    }
  }

  _flush(done) {
    done(this.ended ? null : new Error('stream cut off'));
  }
}

// reads frames until the end frame: header first, then data
async function* frames(decoder) {
  for await (const f of decoder) {
    if (f.type === END) return;
    yield f;
  }
}

// writes with backpressure, so a slow browser or disk slows the sender instead of filling memory
async function write(stream, buf) {
  if (!stream.write(buf)) await new Promise((resolve, reject) => {
    stream.once('drain', resolve);
    stream.once('close', () => reject(new Error('closed')));
  });
}

// ---------- host side (the machine others connect to) ----------

const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);
const isLoopback = req => LOOPBACK.has(req.socket.remoteAddress);

// response headers worth carrying across; the rest belong to the hop
const KEEP = ['content-type', 'content-length', 'content-disposition', 'cache-control', 'content-security-policy', 'x-content-type-options'];
const pick = (h, keys) => Object.fromEntries(keys.filter(k => h[k] !== undefined).map(k => [k, h[k]]));

function createHost({ port, password }) {
  const me = loadIdentity();
  const pwKey = passwordKey(password, me.pub);
  const sessions = new Map(); // session id hex -> { traffic, seen: Set of stream ids }

  // POST /peer/hello  body {e, s}: the connecting ferry's ephemeral and long-term public keys
  function hello(req, res) {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', c => { body += c; if (body.length > 4096) req.destroy(); });
    req.on('end', () => {
      try {
        const { e, s } = JSON.parse(body);
        const eB = unb64(e);
        const sB = unb64(s);
        if (eB.length !== 32 || sB.length !== 32) throw new Error('bad keys');

        const eph = crypto.generateKeyPairSync('x25519');
        const eA = rawPublic(eph.publicKey);
        const keys = sessionKeys({
          dh1: dh(eph.privateKey, eB),
          dh2: dh(me.privateKey, eB),
          dh3: dh(eph.privateKey, sB),
          transcript: sha256(eB, sB, eA, me.pub),
          pwKey,
        });

        const sid = crypto.randomBytes(16).toString('hex');
        sessions.set(sid, { traffic: keys.traffic, seen: new Set() });
        if (sessions.size > 64) sessions.delete(sessions.keys().next().value); // oldest first

        const peers = readPeers();
        const id = sB.toString('hex');
        const from = req.socket.remoteAddress.replace(/^::ffff:/, '');
        if (!peers[`peer:${id}`]) {
          peers[`peer:${id}`] = { first: Date.now(), from };
          writePeers(peers);
          console.log(`\n  New peer connected from ${from}. Code: ${shortCode(me.pub, sB)}`);
          console.log('  Check that the other machine shows the same code. If it does not, something is in between.\n');
        } else {
          console.log(`  Peer reconnected from ${from} (code ${shortCode(me.pub, sB)})`);
        }

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ e: b64(eA), s: b64(me.pub), sid, confirm: b64(keys.confirm) }));
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end('{"error":"bad handshake"}');
      }
    });
  }

  // POST /peer/req: one encrypted request in, one encrypted response out.
  // The decrypted request is replayed against this same server on 127.0.0.1, so every route works unchanged.
  async function request(req, res) {
    const fail = (code, msg) => {
      if (!res.headersSent) { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ error: msg })); }
      else res.destroy();
    };

    const session = sessions.get(String(req.headers['x-ferry-session']));
    const streamHex = String(req.headers['x-ferry-stream'] || '');
    if (!session) return fail(401, 'unknown session');
    if (!/^[a-f0-9]{32}$/.test(streamHex)) return fail(400, 'bad stream');
    if (session.seen.has(streamHex)) return fail(409, 'replayed stream'); // a recorded request cannot be sent again
    session.seen.add(streamHex);

    const streamId = Buffer.from(streamHex, 'hex');
    const decoder = new Decoder(streamKey(session.traffic, streamId, 'up'));
    const it = frames(req.pipe(decoder));
    decoder.on('error', () => {}); // surfaced through the iterator below

    let head;
    try {
      const first = await it.next();
      if (first.done || first.value.type !== HEAD) throw new Error('no header');
      head = JSON.parse(first.value.payload);
    } catch {
      return fail(401, 'could not decrypt: wrong password or not the same ferry');
    }

    const url = String(head.u || '');
    if (!['GET', 'POST', 'DELETE'].includes(head.m) || !url.startsWith('/') || url.startsWith('/peer/')) return fail(400, 'bad request');

    const local = http.request({
      host: '127.0.0.1',
      port,
      method: head.m,
      path: url,
      headers: pick(head.h || {}, ['content-type']),
    });

    local.on('response', lr => {
      const enc = new Encoder(streamKey(session.traffic, streamId, 'down'));
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Cache-Control': 'no-cache' });
      res.flushHeaders();
      enc.header({ s: lr.statusCode, h: pick(lr.headers, KEEP) });
      lr.pipe(enc).pipe(res);
      lr.on('error', () => res.destroy());
    });
    local.on('error', () => fail(502, 'local request failed'));

    // the far side hung up (closed tab, cancelled download): stop the local request too, so presence and streams clean up
    res.on('close', () => { if (!res.writableFinished) local.destroy(); });

    try {
      for await (const f of it) await write(local, f.payload);
      local.end();
    } catch {
      local.destroy(); // tampered or cut-off upload: the upload route deletes its partial file
      res.destroy();
    }
  }

  return { hello, request };
}

// ---------- client side (B: `ferry --peer A`) ----------

function ask(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise(resolve => {
    rl.question(question, answer => { resolve(answer); rl.close(); });
    rl.on('close', () => resolve(''));
  });
}

function postJSON(target, pathname, body) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: target.host, port: target.port, method: 'POST', path: pathname, headers: { 'Content-Type': 'application/json' } }, res => {
      let data = '';
      res.setEncoding('utf8');
      res.on('data', c => { data += c; });
      res.on('end', () => {
        if (res.statusCode !== 200) return reject(new Error(`${pathname} answered ${res.statusCode}: ${data}`));
        try { resolve(JSON.parse(data)); } catch { reject(new Error(`${pathname} sent something that is not ferry`)); }
      });
    });
    r.on('error', reject);
    r.setTimeout(10000, () => r.destroy(new Error('timed out')));
    r.end(JSON.stringify(body));
  });
}

function parseTarget(s) {
  const m = String(s).match(/^(?:https?:\/\/)?(\[[^\]]+\]|[^:/]+)(?::(\d+))?\/?$/);
  if (!m) throw new Error(`--peer should look like 192.168.1.5:8080, got "${s}"`);
  return { host: m[1].replace(/^\[|\]$/g, ''), port: Number(m[2]) || 8080, label: `${m[1]}:${Number(m[2]) || 8080}` };
}

function createClient({ peer, password }) {
  const target = parseTarget(peer);
  const me = loadIdentity();
  let session = null;   // { sid, traffic }
  let pending = null;   // in-flight handshake, shared by concurrent requests

  async function handshake() {
    const eph = crypto.generateKeyPairSync('x25519');
    const eB = rawPublic(eph.publicKey);
    const reply = await postJSON(target, '/peer/hello', { e: b64(eB), s: b64(me.pub) });

    const eA = unb64(reply.e);
    const sA = unb64(reply.s);
    if (eA.length !== 32 || sA.length !== 32 || !/^[a-f0-9]{32}$/.test(reply.sid)) throw new Error('bad handshake reply');

    // pin check first: a known host must present the same long-term key it did the first time
    const peers = readPeers();
    const pinned = peers[`host:${target.label}`];
    const code = shortCode(me.pub, sA);
    if (pinned && pinned !== sA.toString('hex')) {
      throw new Error(`The ferry at ${target.label} has a different key than last time (code now ${code}). ` +
        `If you reinstalled ferry there or deleted its ${HOME}, remove "host:${target.label}" from ${PEERS} and connect again. ` +
        'Otherwise something between the two machines is impersonating it.');
    }

    const keys = sessionKeys({
      dh1: dh(eph.privateKey, eA),
      dh2: dh(eph.privateKey, sA),
      dh3: dh(me.privateKey, eA),
      transcript: sha256(eB, me.pub, eA, sA),
      pwKey: passwordKey(password, sA),
    });

    // proves the reply came from whoever holds the long-term key sA
    const confirm = unb64(reply.confirm);
    if (confirm.length !== 32 || !crypto.timingSafeEqual(confirm, keys.confirm)) throw new Error('handshake check failed: something in between altered it');

    if (!pinned) {
      console.log(`\n  First connection to ${target.label}. Code: ${code}`);
      console.log('  The ferry on that machine just printed a code too. They must match exactly.');
      const answer = await ask('  Do they match? Type yes to trust it: ');
      if (!/^y(es)?$/i.test(answer.trim())) throw new Error('codes not confirmed; nothing was sent');
      peers[`host:${target.label}`] = sA.toString('hex');
      writePeers(peers);
      console.log('  Trusted. Next time this connects without asking.\n');
    }

    session = { sid: reply.sid, traffic: keys.traffic };
    return session;
  }

  function connect(fresh = false) {
    if (session && !fresh) return Promise.resolve(session);
    pending ??= handshake().finally(() => { pending = null; });
    return pending;
  }

  // one bodyless round trip at startup, so a wrong password shows up in the terminal instead of as a broken page
  async function probe() {
    const s = await connect();
    const streamId = crypto.randomBytes(16);
    const enc = new Encoder(streamKey(s.traffic, streamId, 'up'));
    const status = await new Promise((resolve, reject) => {
      const up = http.request({
        host: target.host,
        port: target.port,
        method: 'POST',
        path: '/peer/req',
        headers: { 'Content-Type': 'application/octet-stream', 'X-Ferry-Session': s.sid, 'X-Ferry-Stream': streamId.toString('hex') },
      }, r => { r.resume(); resolve(r.statusCode); });
      up.on('error', reject);
      enc.pipe(up);
      enc.header({ m: 'GET', u: '/api/info', h: {} });
      enc.end();
    });
    if (status === 401) throw new Error('the other ferry could not decrypt this one: the password is wrong or missing on one side');
    if (status !== 200) throw new Error(`the other ferry answered ${status}`);
  }

  // forwards one browser request to the host, encrypted both ways
  async function forward(req, res, retry = true) {
    const hasBody = Number(req.headers['content-length']) > 0 || req.headers['transfer-encoding'] !== undefined;

    let s;
    try { s = await connect(); } catch (err) {
      console.error(`  Could not reach ${target.label}: ${err.message}`);
      res.writeHead(502, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ error: 'peer unreachable' }));
    }

    const streamId = crypto.randomBytes(16);
    const enc = new Encoder(streamKey(s.traffic, streamId, 'up'));
    const up = http.request({
      host: target.host,
      port: target.port,
      method: 'POST',
      path: '/peer/req',
      headers: { 'Content-Type': 'application/octet-stream', 'X-Ferry-Session': s.sid, 'X-Ferry-Stream': streamId.toString('hex') },
    });

    enc.header({ m: req.method, u: req.url, h: pick(req.headers, ['content-type']) });
    enc.pipe(up);
    if (hasBody) req.pipe(enc);
    else enc.end();

    res.on('close', () => { if (!res.writableFinished) up.destroy(); });

    up.on('error', () => {
      if (!res.headersSent) { res.writeHead(502, { 'Content-Type': 'application/json' }); res.end('{"error":"peer connection lost"}'); }
      else res.destroy();
    });

    up.on('response', async ur => {
      // the host restarted and forgot the session: handshake again (silently, the key is pinned) and retry if nothing was consumed
      if (ur.statusCode === 401 && retry && !hasBody) {
        ur.resume();
        try { await connect(true); } catch {}
        return forward(req, res, false);
      }
      if (ur.statusCode === 401) session = null;

      if (ur.statusCode !== 200) {
        let msg = '';
        ur.setEncoding('utf8');
        ur.on('data', c => { msg += c; });
        ur.on('end', () => {
          if (ur.statusCode === 401) console.error(`  ${target.label} refused: ${msg} (check --password on both machines)`);
          res.writeHead(502, { 'Content-Type': 'application/json' });
          res.end(msg || '{"error":"peer refused"}');
        });
        return;
      }

      const decoder = new Decoder(streamKey(s.traffic, streamId, 'down'));
      decoder.on('error', () => {});
      try {
        let started = false;
        for await (const f of frames(ur.pipe(decoder))) {
          if (!started) {
            const head = JSON.parse(f.payload);
            res.writeHead(head.s, head.h);
            res.flushHeaders();
            started = true;
          } else {
            await write(res, f.payload);
          }
        }
        res.end();
      } catch {
        res.destroy(); // tampered or cut off: the browser sees a failed download, never a silently short file
      }
    });
  }

  return { target, connect, probe, forward };
}

module.exports = { createHost, createClient, isLoopback, shortCode, Encoder, Decoder, frames };
