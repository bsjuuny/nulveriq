// BBS signing and proof checking. There is no BBS library for the Java services, so the issuer and each shop
// run this next to them: "signer" holds the issuer's BBS key, "verifier" holds no secret and keeps nothing.
import * as bbs from '@digitalbazaar/bbs-signatures';
import { timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';

const ciphersuite = 'BLS12-381-SHA-256';
const header = new TextEncoder().encode('nq-zk-age-v1'); // the wallet uses the same value
const MAX_BODY_BYTES = 16 * 1024;

const role = process.env.NQ_ZK_ROLE;
const port = Number(process.env.NQ_PORT);
if (!['signer', 'verifier'].includes(role) || !port) throw new Error('NQ_ZK_ROLE and NQ_PORT are required');

const utf8 = (text) => new TextEncoder().encode(text);
const b64u = (bytes) => Buffer.from(bytes).toString('base64url');
const unb64u = (text) => new Uint8Array(Buffer.from(String(text), 'base64url'));
const isTextList = (value) => Array.isArray(value) && value.length <= 16 && value.every((v) => typeof v === 'string');

/** Development-only key storage: a plain file in the issuer's data directory. */
async function signingKey(dir) {
  const file = join(dir, 'bbs-key.json');
  if (!existsSync(file)) {
    const pair = await bbs.generateKeyPair({ ciphersuite });
    mkdirSync(dir, { recursive: true });
    writeFileSync(file, JSON.stringify({ secretKey: b64u(pair.secretKey), publicKey: b64u(pair.publicKey) }), { mode: 0o600 });
  }
  const stored = JSON.parse(readFileSync(file, 'utf8'));
  return { secretKey: unb64u(stored.secretKey), publicKey: unb64u(stored.publicKey) };
}

async function signerRoutes() {
  const key = await signingKey(process.env.NQ_DATA_DIR);
  const token = Buffer.from(process.env.NQ_ZK_SIGNER_TOKEN ?? '');
  if (!token.length) throw new Error('NQ_ZK_SIGNER_TOKEN is required');
  const authorized = (req) => {
    const given = Buffer.from(String(req.headers['x-signer-token'] ?? ''));
    return given.length === token.length && timingSafeEqual(given, token);
  };
  return {
    'GET /public-key': async () => [200, { publicKey: b64u(key.publicKey) }],
    'POST /sign': async (body, req) => {
      if (!authorized(req)) return [401, { error: 'signer_token' }];
      if (!isTextList(body.messages)) return [400, { error: 'invalid_messages' }];
      const signature = await bbs.sign({ ...key, header, messages: body.messages.map(utf8), ciphersuite });
      return [200, { signature: b64u(signature), publicKey: b64u(key.publicKey) }];
    },
  };
}

// The caller (the shop) decides every disclosed value and position; nothing here comes from the holder
// except the proof bytes.
const verifierRoutes = () => ({
  'POST /verify': async ({ publicKey, proof, messages, indexes, presentationHeader }) => {
    if (!isTextList(messages) || !Array.isArray(indexes) || typeof presentationHeader !== 'string') {
      return [400, { error: 'invalid_request' }];
    }
    try {
      const valid = await bbs.verifyProof({
        publicKey: unb64u(publicKey), proof: unb64u(proof), header, presentationHeader: utf8(presentationHeader),
        disclosedMessages: messages.map(utf8), disclosedMessageIndexes: indexes, ciphersuite,
      });
      return [200, { valid: valid === true }];
    } catch {
      return [200, { valid: false }]; // malformed points and lengths are rejections, not errors
    }
  },
});

const routes = role === 'signer' ? await signerRoutes() : verifierRoutes();

createServer((req, res) => {
  const answer = (status, body) => {
    res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(body));
  };
  // Loopback services only: a rebound host or any browser page (which sends Origin) is refused.
  if (req.headers.host !== `127.0.0.1:${port}` || req.headers.origin) return answer(403, { error: 'forbidden' });
  const route = routes[`${req.method} ${req.url}`];
  if (!route) return answer(404, { error: 'not_found' });
  const chunks = [];
  let size = 0;
  req.on('data', (chunk) => {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) req.destroy();
    else chunks.push(chunk);
  });
  req.on('end', async () => {
    try {
      const body = size ? JSON.parse(Buffer.concat(chunks)) : {};
      answer(...await route(body ?? {}, req));
    } catch {
      answer(400, { error: 'bad_request' });
    }
  });
}).listen(port, '127.0.0.1');
