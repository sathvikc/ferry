// Self-signed TLS certificate for ferry, built by hand in DER so it needs no openssl binary
// (which Windows usually lacks) and no npm packages: node:crypto makes the key and the signature,
// this file only lays out the bytes of the X.509 structure around them.
//
// The certificate is kept in FERRY_HOME (default ~/.ferry/tls), so its fingerprint stays the same across
// restarts and browsers keep trusting it. It is rebuilt only when it nears expiry or when this machine
// gets a LAN address it does not cover yet (the new one is added to the old ones).

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const net = require('node:net');
const crypto = require('node:crypto');

const HOME = path.resolve(process.env.FERRY_HOME || path.join(os.homedir(), '.ferry'));
const DIR = path.join(HOME, 'tls');
const KEY = path.join(DIR, 'key.pem');
const CERT = path.join(DIR, 'cert.pem');

const DAY = 24 * 60 * 60 * 1000;
const VALID_DAYS = 397;     // browsers reject longer-lived server certificates even when you click through
const RENEW_DAYS = 30;

// ---------- DER encoding ----------

function len(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  for (; n > 0; n >>= 8) bytes.unshift(n & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts.map(p => Buffer.from(p)));
  return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
};

const seq = (...parts) => tlv(0x30, ...parts);
const set = (...parts) => tlv(0x31, ...parts);
const ctx = (n, ...parts) => tlv(0xa0 + n, ...parts);       // [n] constructed, explicit
const bool = b => tlv(0x01, [b ? 0xff : 0]);
const octets = buf => tlv(0x04, buf);
const bits = buf => tlv(0x03, [0], buf);                     // no unused bits
const utf8 = s => tlv(0x0c, Buffer.from(s, 'utf8'));

function int(buf) {
  let b = Buffer.from(buf);
  while (b.length > 1 && b[0] === 0 && b[1] < 0x80) b = b.subarray(1);
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]); // keep it positive
  return tlv(0x02, b);
}

function oid(dotted) {
  const [a, b, ...rest] = dotted.split('.').map(Number);
  const out = [40 * a + b];
  for (const n of rest) {
    const chunk = [n & 0x7f];
    for (let v = n >>> 7; v > 0; v >>>= 7) chunk.unshift((v & 0x7f) | 0x80);
    out.push(...chunk);
  }
  return tlv(0x06, out);
}

// UTCTime up to 2049, GeneralizedTime after, as RFC 5280 requires
function time(d) {
  const iso = d.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z'; // YYYYMMDDHHMMSSZ
  return d.getUTCFullYear() < 2050 ? tlv(0x17, iso.slice(2)) : tlv(0x18, iso);
}

// ---------- certificate ----------

const ECDSA_SHA256 = seq(oid('1.2.840.10045.4.3.2'));

function ipBytes(ip) {
  if (net.isIPv4(ip)) return Buffer.from(ip.split('.').map(Number));
  // expand :: and write the eight 16-bit groups
  const [head, tail = ''] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const groups = ip.includes('::') ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h;
  return Buffer.concat(groups.map(g => { const b = Buffer.alloc(2); b.writeUInt16BE(parseInt(g, 16)); return b; }));
}

function build({ privateKey, publicKey, names, ips }) {
  const now = Date.now();
  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;
  serial[0] |= 0x01;

  const name = seq(set(seq(oid('2.5.4.3'), utf8(`ferry on ${os.hostname()}`.slice(0, 64)))));

  const san = seq(
    ...names.map(n => tlv(0x82, Buffer.from(n))),   // dNSName
    ...ips.map(ip => tlv(0x87, ipBytes(ip))),        // iPAddress
  );

  const ext = (id, critical, value) => seq(oid(id), ...(critical ? [bool(true)] : []), octets(value));
  const extensions = ctx(3, seq(
    ext('2.5.29.19', true, seq()),                                   // basicConstraints: not a CA
    ext('2.5.29.15', true, tlv(0x03, [0x07, 0x80])),                 // keyUsage: digitalSignature
    ext('2.5.29.37', false, seq(oid('1.3.6.1.5.5.7.3.1'))),          // extKeyUsage: serverAuth
    ext('2.5.29.17', false, san),                                    // subjectAltName
  ));

  const tbs = seq(
    ctx(0, int([2])),                                                // version v3
    int(serial),
    ECDSA_SHA256,
    name,                                                            // issuer = subject: self-signed
    seq(time(new Date(now - DAY)), time(new Date(now + VALID_DAYS * DAY))),
    name,
    publicKey.export({ type: 'spki', format: 'der' }),
    extensions,
  );

  const signature = crypto.sign('sha256', tbs, privateKey);          // DER-encoded ECDSA by default
  return seq(tbs, ECDSA_SHA256, bits(signature));
}

// ---------- load or create ----------

const toPem = der => `-----BEGIN CERTIFICATE-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;

// "AB 12 CD ..." the way Chrome and Safari show it in their certificate viewers
const fingerprint = x509 => x509.fingerprint256.replace(/:/g, ' ');

function load(lanIPs) {
  fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
  const want = ['127.0.0.1', '::1', ...lanIPs];

  let privateKey;
  try { privateKey = crypto.createPrivateKey(fs.readFileSync(KEY)); } catch {}

  let reason = 'first start';
  let keepIps = [];
  if (privateKey) {
    try {
      const pem = fs.readFileSync(CERT, 'utf8');
      const x = new crypto.X509Certificate(pem);
      const covered = want.every(ip => x.checkIP(ip));
      const fresh = new Date(x.validTo).getTime() - Date.now() > RENEW_DAYS * DAY;
      if (covered && fresh && x.checkPrivateKey(privateKey)) {
        return { key: fs.readFileSync(KEY), cert: pem, fingerprint: fingerprint(x), renewed: null };
      }
      reason = !fresh ? 'the old one was about to expire' : 'this machine has a new network address';
      keepIps = (x.subjectAltName || '').split(', ').filter(s => s.startsWith('IP Address:')).map(s => s.slice(11));
    } catch {}
  }

  if (!privateKey) {
    ({ privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }));
    fs.writeFileSync(KEY, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  }

  // keep addresses from before, so moving between home and office does not flip the certificate back and forth
  const seen = new Set();
  const ips = [...want, ...keepIps.filter(ip => net.isIP(ip))]
    .filter(ip => { const k = ipBytes(ip).toString('hex'); return !seen.has(k) && seen.add(k); })
    .slice(0, 32);
  const host = os.hostname().toLowerCase();
  const names = ['localhost', ...(/^[a-z0-9-]+(\.[a-z0-9-]+)*$/.test(host) ? [host, ...(host.includes('.') ? [] : [`${host}.local`])] : [])];
  const der = build({ privateKey, publicKey: crypto.createPublicKey(privateKey), names, ips });
  const pem = toPem(der);
  fs.writeFileSync(CERT, pem, { mode: 0o600 });

  return { key: fs.readFileSync(KEY), cert: pem, fingerprint: fingerprint(new crypto.X509Certificate(pem)), renewed: reason };
}

module.exports = { load, build, CERT };
