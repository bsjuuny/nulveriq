// End-to-end: starts the whole stack on a throwaway data directory and drives it with Edge.
import * as bbs from '@digitalbazaar/bbs-signatures';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import { createAuthenticator } from './softAuthenticator.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const SHOP_A = 'http://shop-a.localhost:5201';
const SHOP_B = 'http://shop-b.localhost:5202';
const WALLET = 'http://wallet.localhost:5203';
const CARRIER = 'http://carrier.localhost:5204';
const LAB = 'http://lab.localhost:5205';
const COLD = 'http://cold.localhost:5208';
const CANARY = 'CANARY-ADDR-001';
const ZK_SLOT = 20;

let stack;
let browser;
let context;
let data;
let secrets;
const pages = {};

before(async () => {
  data = mkdtempSync(join(tmpdir(), 'nq-e2e-'));
  stack = spawn(process.execPath, [join(root, 'scripts', 'start.mjs')], {
    detached: process.platform !== 'win32', // own process group, so a forced stop reaches the Java processes
    env: { ...process.env, NQ_DEMO_DATA: data, NQ_STOP_ON_STDIN_END: '1', NQ_RECOVERY_DELAY: 'PT15S', NQ_ZK_SLOT_SECONDS: String(ZK_SLOT) },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let output = '';
  await new Promise((ready, reject) => {
    const collect = (chunk) => {
      output += chunk;
      if (output.includes('NQ-READY')) ready();
    };
    stack.stdout.on('data', collect);
    stack.stderr.on('data', collect);
    stack.on('exit', () => reject(new Error(`stack did not start:\n${output}`)));
  });
  secrets = JSON.parse(readFileSync(join(data, 'secrets.json'), 'utf8'));
  browser = await chromium.launch({ channel: process.env.NQ_BROWSER ?? 'msedge' });
  context = await browser.newContext();
  context.setDefaultTimeout(20_000);
}, { timeout: 120_000 });

async function stopStack() {
  if (!stack || stack.exitCode !== null || stack.signalCode !== null) return;
  const exited = new Promise((done) => stack.once('exit', done));
  stack.stdin.end();
  // A stack that ignores the request must not hang the run: kill it together with its Java processes.
  const force = setTimeout(() => {
    if (process.platform === 'win32') spawnSync('taskkill', ['/pid', String(stack.pid), '/t', '/f']);
    else process.kill(-stack.pid, 'SIGKILL');
  }, 20_000);
  await exited;
  clearTimeout(force);
  await new Promise((r) => setTimeout(r, 1500)); // let the Java processes release their files
}

after(async () => {
  await browser?.close();
  await stopStack();
  rmSync(data, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 });
});

async function open(url, { authenticator = false, ctx = context } = {}) {
  const page = await ctx.newPage();
  if (authenticator) {
    const cdp = await ctx.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
    });
  }
  await page.goto(url);
  return page;
}

const click = (page, name) => page.getByRole('button', { name, exact: true }).first().click();

async function expectStatus(page, text, ok = true) {
  const status = page.getByTestId('status');
  await status.filter({ hasText: text }).waitFor();
  assert.equal(await status.getAttribute('data-ok'), String(ok), await status.innerText());
}

/** Clicks a button that opens the wallet, approves there and returns who the wallet said was asking. */
async function viaWallet(page, button) {
  const [popup] = await Promise.all([page.waitForEvent('popup'), click(page, button)]);
  const requester = await popup.getByTestId('requester').innerText();
  await click(popup, '승인');
  return requester;
}

async function issue(persona) {
  await pages.wallet.getByLabel('가상 인물').selectOption(persona);
  await click(pages.wallet, '발급받기');
  await expectStatus(pages.wallet, '2개를 발급');
}

/** Direct HTTP to a service, bypassing the browser. */
function http(port, method, path, { headers = {}, body, jar } = {}) {
  return new Promise((done, reject) => {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const req = request({
      host: '127.0.0.1', port, method, path,
      headers: { ...(payload && { 'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) }), ...(jar?.cookie && { cookie: jar.cookie }), ...headers },
    }, (res) => {
      let text = '';
      res.on('data', (c) => (text += c));
      res.on('end', () => {
        const cookie = res.headers['set-cookie']?.[0]?.split(';')[0];
        if (jar && cookie) jar.cookie = cookie;
        let json;
        try { json = JSON.parse(text); } catch { /* empty or not JSON */ }
        done({ status: res.statusCode, json });
      });
    });
    req.on('error', reject);
    req.end(payload);
  });
}

test('passkey sign-up, login and replayed login', async () => {
  pages.wallet = await open(WALLET);
  await issue('adult');

  pages.a = await open(SHOP_A, { authenticator: true });
  await pages.a.getByLabel('별명').fill('alpha-user');
  await click(pages.a, '패스키로 가입');
  await expectStatus(pages.a, '가입했습니다');
  await click(pages.a, '로그아웃');
  await expectStatus(pages.a, '로그아웃');
  await click(pages.a, '패스키로 로그인');
  await expectStatus(pages.a, '로그인했습니다');
  await click(pages.a, '로그아웃');
  await expectStatus(pages.a, '로그아웃');
  await click(pages.a, '방금 로그인 응답 재전송');
  await expectStatus(pages.a, '로그인 거부', false);
  await click(pages.a, '패스키로 로그인');
  await expectStatus(pages.a, '로그인했습니다');

  pages.b = await open(SHOP_B, { authenticator: true });
  await pages.b.getByLabel('별명').fill('beta-user');
  await click(pages.b, '패스키로 가입');
  await expectStatus(pages.b, '가입했습니다');
});

test('age proof discloses one claim and cannot be replayed', async () => {
  await click(pages.a, '와인 (성인 전용, 가상) 주문');
  await expectStatus(pages.a, '성인 증명이 먼저', false);
  assert.equal(await viaWallet(pages.a, '지갑으로 성인 증명'), SHOP_A);
  await expectStatus(pages.a, '성인 확인 완료');
  await click(pages.a, '방금 증명 재전송');
  await expectStatus(pages.a, 'nonce가 다릅니다', false);
});

test('address reaches the carrier only, under limits', async () => {
  await click(pages.a, '와인 (성인 전용, 가상) 주문');
  await expectStatus(pages.a, '주문했습니다');
  await viaWallet(pages.a, '배송지 보내기');
  await expectStatus(pages.a, '전달했습니다');

  pages.carrier = await open(CARRIER);
  const token = pages.carrier.getByLabel('담당자 토큰');
  await token.fill('wrong-token');
  await click(pages.carrier, '배송 목록');
  await expectStatus(pages.carrier, '담당자 토큰이 필요', false);
  await token.fill(secrets.carrierOperatorToken);
  await click(pages.carrier, '배송 목록');
  await expectStatus(pages.carrier, '완료');
  await click(pages.carrier, '주소 열람');
  await pages.carrier.getByTestId('address').filter({ hasText: CANARY }).waitFor();
  await click(pages.carrier, '배송 완료');
  await pages.carrier.getByRole('cell', { name: 'DELIVERED' }).waitFor();
  await click(pages.carrier, '주소 열람');
  await expectStatus(pages.carrier, '열람 불가', false);

  // The shop page still shows SHIPPING: cancelling a delivered parcel must be refused and the state corrected.
  await click(pages.a, '취소');
  await expectStatus(pages.a, '지금 주문 상태에서는', false);
  await pages.a.getByRole('cell', { name: 'DELIVERED' }).waitFor();

  await click(pages.a, '반품');
  await expectStatus(pages.a, '반품 접수');
  await click(pages.carrier, '배송 목록');
  await pages.carrier.getByRole('cell', { name: 'RETURNING' }).waitFor();
  for (let view = 1; view <= 3; view++) {
    await click(pages.carrier, '주소 열람');
    await pages.carrier.getByRole('cell', { name: `${view}/3` }).waitFor();
  }
  await click(pages.carrier, '주소 열람');
  await expectStatus(pages.carrier, '열람 불가', false);
  await click(pages.carrier, '회수 완료');
  await pages.carrier.getByRole('cell', { name: 'RETURNED (삭제됨)' }).waitFor();
  await click(pages.a, '상태 새로고침');
  await pages.a.getByRole('cell', { name: 'RETURNED' }).waitFor();

  await click(pages.a, '머그컵 주문');
  await expectStatus(pages.a, '주문했습니다');
  await viaWallet(pages.a, '배송지 보내기');
  await expectStatus(pages.a, '전달했습니다');
  await click(pages.a, '취소');
  await expectStatus(pages.a, '폐기했습니다');
  await click(pages.carrier, '배송 목록');
  await pages.carrier.getByRole('cell', { name: 'CANCELLED (삭제됨)' }).waitFor();
});

test('lab: leaked databases open the legacy account but not the passkey accounts', async () => {
  const lab = await open(LAB);
  const log = lab.getByTestId('log');
  await click(lab, 'DB 유출');
  await expectStatus(lab, '가져왔습니다');
  const dump = JSON.parse(await lab.getByTestId('dump').innerText());
  for (const shop of Object.values(dump)) {
    const passkeyData = JSON.stringify([shop.accounts, shop.credentials, shop.orders]);
    for (const secret of [CANARY, '김가상', '1990-03-14']) assert.ok(!passkeyData.includes(secret), secret);
  }
  await click(lab, '기존 방식 계정 탈취');
  await expectStatus(lab, '기존 방식은 뚫렸습니다');
  await log.filter({ hasText: '김가상' }).filter({ hasText: 'LEGACY-ADDR-001' }).waitFor(); // what was actually stolen
  await click(lab, '패스키 계정 위조 로그인');
  await expectStatus(lab, '패스키 계정은 막혔습니다');
  await click(lab, '다른 사이트에서 패스키 요청');
  await expectStatus(lab, '브라우저가 차단');
  await click(lab, '두 DB 결합');
  await log.filter({ hasText: '패스키 데이터의 공통 값 0개' }).waitFor();
  await click(lab, '유출 DB에서 검색');
  await log.filter({ hasText: 'operator_required' }).waitFor();
  assert.match(await log.innerText(), /"CANARY" 가 있는 DB: 0개/);
  pages.lab = lab;
});

test('a relaying site gets nothing from the wallet', async () => {
  const [popup] = await Promise.all([
    pages.lab.waitForEvent('popup'),
    pages.lab.evaluate((wallet) => {
      const opened = window.open(`${wallet}/?request=1`, 'relay', 'width=480,height=720');
      window.addEventListener('message', (event) => {
        if (event.data?.type === 'nq-ready') opened.postMessage({ type: 'nq-age', nonce: 'relayed-nonce', requestId: 'relayed' }, wallet);
      });
    }, WALLET),
  ]);
  assert.equal(await popup.getByTestId('requester').innerText(), LAB);
  assert.equal(await popup.getByRole('button', { name: '승인' }).count(), 0);
  await popup.close();
});

async function issueZk(persona) {
  await pages.wallet.getByLabel('가상 인물').selectOption(persona);
  await click(pages.wallet, '영지식 자격증명 받기');
  await expectStatus(pages.wallet, '영지식 자격증명을 받았습니다');
}

test('zero-knowledge age proof: one credential for both shops, with only the expiry in common', async () => {
  // Issue both adults early in one time slot, so that they receive the same expiry.
  await wait(ZK_SLOT * 1000 - (Date.now() % (ZK_SLOT * 1000)) + 300);
  await issueZk('adult2');
  await issueZk('adult');
  assert.equal(await viaWallet(pages.a, '영지식 증명으로 성인 확인'), SHOP_A);
  await expectStatus(pages.a, '영지식 증명으로 성인 확인 완료');
  await click(pages.a, '방금 영지식 증명 재전송');
  await expectStatus(pages.a, '영지식 증명이 맞지 않습니다', false);
  await viaWallet(pages.b, '영지식 증명으로 성인 확인');
  await expectStatus(pages.b, '영지식 증명으로 성인 확인 완료');

  const proofs = [];
  const expiries = [];
  for (const port of [8081, 8082]) {
    const { json } = await http(port, 'GET', '/api/lab/dump');
    const row = json.captured_presentations.findLast((r) => r.KIND === 'zk');
    const [expiry, proof] = row.RECEIVED.split('.');
    expiries.push(expiry);
    proofs.push(Buffer.from(proof, 'base64url'));
  }
  // The expiry is the one value both shops do get, which is why it must be shared by many people.
  assert.equal(expiries[0], expiries[1]);
  // The same credential, shown twice: no 16-byte piece of one proof appears in the other. This catches a
  // signature or key being passed through; it is not a proof of unlinkability, which rests on BBS itself.
  const pieces = Array.from({ length: proofs[0].length - 15 }, (_, i) => proofs[0].subarray(i, i + 16));
  assert.equal(pieces.filter((piece) => proofs[1].includes(piece)).length, 0);

  await click(pages.lab, 'DB 유출');
  await expectStatus(pages.lab, '가져왔습니다');
  await pages.lab.getByLabel('발급자 토큰').fill(secrets.issuerOperatorToken);
  await click(pages.lab, '기록 맞대기');
  await expectStatus(pages.lab, '맞춰 봤습니다');
  const log = await pages.lab.getByTestId('log').innerText();
  assert.match(log, /shop-a SD-JWT 증명 → 증명 번호 \d+ = adult/); // the older route can be traced
  assert.match(log, /shop-a 영지식 증명 → 발급 서명과 일치 0건/);
  assert.match(log, /shop-b 영지식 증명 → 발급 서명과 일치 0건/);
  assert.match(log, /shop-a 영지식 증명 → [^\n]*같은 만료 시각을 받은 사람 2명/);
});

/** A signed-in shop session that does not use the browser. */
async function softSession(port, origin) {
  const headers = { origin };
  const jar = {};
  const authenticator = createAuthenticator();
  const options = await http(port, 'POST', '/api/register/options', { headers, jar, body: { nickname: 'zk-soft' } });
  const credential = authenticator.register(options.json, { origin, rpId: new URL(origin).hostname });
  assert.equal((await http(port, 'POST', '/api/register/verify', { headers, jar, body: { credential } })).status, 200);
  const post = (path, body) => http(port, 'POST', path, { headers, jar, body });
  return { post };
}

test('zero-knowledge checks: minors, edited values and other shops are refused; revocation waits for expiry', async () => {
  const zkCredential = async (persona) =>
    http(8083, 'POST', '/api/zk/issue', { body: { personaId: persona } });
  const prove = async (credential, audience, nonce, indexes = [0, 1, 2, 5]) => Buffer.from(await bbs.deriveProof({
    publicKey: Buffer.from(credential.publicKey, 'base64url'),
    signature: Buffer.from(credential.signature, 'base64url'),
    header: Buffer.from('nq-zk-age-v1'),
    messages: credential.messages.map((m) => Buffer.from(m)),
    presentationHeader: Buffer.from(`${audience}\n${nonce}`),
    disclosedMessageIndexes: indexes,
    ciphersuite: 'BLS12-381-SHA-256',
  })).toString('base64url');
  const shop = await softSession(8081, SHOP_A);
  const attempt = async (credential, { audience = SHOP_A, expiresAt = credential.expiresAt, indexes } = {}) => {
    const { json } = await shop.post('/api/age/request', {});
    const proof = await prove(credential, audience, json.nonce, indexes);
    const answer = await shop.post('/api/age/verify-zk', { proof, expiresAt });
    return [answer.status, answer.json?.error];
  };

  const { json: adult } = await zkCredential('adult');
  const { json: minor } = await zkCredential('minor');
  assert.deepEqual(await attempt(adult), [200, undefined], 'control: a correct proof is accepted');
  assert.deepEqual(await attempt(adult, { audience: SHOP_B }), [401, 'zk_rejected']);
  assert.deepEqual(await attempt(adult, { expiresAt: adult.expiresAt + 3600 }), [401, 'zk_rejected']);
  assert.deepEqual(await attempt(minor), [401, 'zk_rejected']);
  assert.deepEqual(await attempt(minor, { indexes: [0, 1, 2, 3] }), [401, 'zk_rejected'], 'cannot swap which value is shown');
  assert.equal((await http(8087, 'POST', '/sign', { body: { messages: ['x'] } })).status, 401);
  assert.equal((await http(8087, 'POST', '/sign', { headers: { 'x-signer-token': secrets.zkSignerToken, origin: LAB }, body: { messages: ['x'] } })).status, 403);

  // Issued just before the revocation, so it surely has time left afterwards.
  const { json: held } = await zkCredential('adult');
  await click(pages.lab, '성인 자격증명 폐기');
  await expectStatus(pages.lab, '폐기했습니다');
  assert.equal((await zkCredential('adult')).status, 403, 'no new credential after revocation');
  assert.equal((await zkCredential('adult2')).status, 200, 'other people are not affected');
  // The limit of this design: the one already held keeps working until it expires.
  assert.deepEqual(await attempt(held), [200, undefined]);
  const orderWine = async () => {
    const answer = await shop.post('/api/orders', { item: 'wine' });
    return [answer.status, answer.json?.error];
  };
  assert.equal((await orderWine())[0], 200);
  await wait(Math.max(0, held.expiresAt * 1000 - Date.now()) + 1500);
  // The adult pass it bought ends with it, long before the usual ten minutes.
  assert.deepEqual(await orderWine(), [403, 'age_proof_required']);
  assert.deepEqual(await attempt(held), [401, 'zk_expired']);
});

test('minors and revoked credentials are refused', async () => {
  await issue('minor');
  await viaWallet(pages.a, '지갑으로 성인 증명');
  await expectStatus(pages.a, '성인이 아닙니다', false);
  await click(pages.a, '와인 (성인 전용, 가상) 주문'); // the earlier successful proof must not survive a failed one
  await expectStatus(pages.a, '성인 증명이 먼저', false);

  await issue('adult');
  await viaWallet(pages.a, '지갑으로 성인 증명');
  await expectStatus(pages.a, '성인 확인 완료');
  await pages.lab.getByLabel('발급자 토큰').fill(secrets.issuerOperatorToken);
  await click(pages.lab, '성인 자격증명 폐기');
  await expectStatus(pages.lab, '폐기했습니다');
  await viaWallet(pages.a, '지갑으로 성인 증명');
  await expectStatus(pages.a, '폐기된 자격증명', false);
  await click(pages.a, '와인 (성인 전용, 가상) 주문');
  await expectStatus(pages.a, '성인 증명이 먼저', false);
});

test('server rejects wrongly bound passkey responses even when the signature is valid', async () => {
  const headers = { origin: SHOP_A };
  const good = { origin: SHOP_A, rpId: 'shop-a.localhost' };
  const authenticator = createAuthenticator();
  const jar = {};
  const options = await http(8081, 'POST', '/api/register/options', { headers, jar, body: { nickname: 'soft' } });
  const registered = await http(8081, 'POST', '/api/register/verify', { headers, jar, body: { credential: authenticator.register(options.json, good) } });
  assert.equal(registered.status, 200);

  const attempt = async (overrides, port = 8081) => {
    const session = {};
    const origin = port === 8081 ? SHOP_A : SHOP_B;
    const challenge = await http(port, 'POST', '/api/login/options', { headers: { origin }, jar: session });
    const credential = authenticator.assert(challenge.json, { ...good, ...overrides });
    return (await http(port, 'POST', '/api/login/verify', { headers: { origin }, jar: session, body: { credential } })).status;
  };
  assert.equal(await attempt({}), 200, 'control: a correct response is accepted');
  const stranger = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;
  assert.equal(await attempt({ signingKey: stranger }), 401, 'right credential ID and bindings, wrong private key');
  assert.equal(await attempt({ origin: LAB }), 401, 'wrong origin');
  assert.equal(await attempt({ rpId: 'lab.localhost' }), 401, 'wrong RP ID');
  assert.equal(await attempt({ challenge: Buffer.alloc(32, 1).toString('base64url') }), 401, 'wrong challenge');
  assert.equal(await attempt({ flags: 0x01 }), 401, 'no user verification');
  assert.equal(await attempt({ origin: SHOP_B, rpId: 'shop-b.localhost' }, 8082), 401, 'credential from another shop');
});

test('local guards: forged origin, rebound host, direct access without credentials', async () => {
  const forged = await http(8081, 'POST', '/api/logout', { headers: { origin: 'http://evil.localhost' }, body: {} });
  assert.equal(forged.status, 403);
  const rebound = await http(8081, 'GET', '/api/lab/dump', { headers: { host: 'evil.example:8081' } });
  assert.equal(rebound.status, 403);
  assert.equal((await http(8084, 'POST', '/api/shop/shipments', { body: { orderRef: 'x', enc: 'x', ciphertext: 'x' } })).status, 401);
  assert.equal((await http(8084, 'GET', '/api/operator/shipments')).status, 401);
  assert.equal((await http(8083, 'POST', '/api/revoke', { body: { personaId: 'adult' } })).status, 401);
});

test('a new wallet request cancels the previous one', async () => {
  await click(pages.a, '머그컵 주문');
  await expectStatus(pages.a, '주문했습니다');
  await click(pages.a, '머그컵 주문');
  await expectStatus(pages.a, '주문했습니다');
  const send = pages.a.getByRole('button', { name: '배송지 보내기' });
  const [first] = await Promise.all([pages.a.waitForEvent('popup'), send.nth(0).click()]);
  await first.getByTestId('requester').waitFor();
  const [second] = await Promise.all([pages.a.waitForEvent('popup'), send.nth(1).click()]);
  await second.getByTestId('requester').waitFor();
  assert.ok(first.isClosed(), 'previous request window is closed');
  await click(second, '승인');
  await expectStatus(pages.a, '전달했습니다');
  assert.equal(await send.count(), 1, 'exactly one order was sent');
});

test('a late failure of a cancelled wallet request leaves the next one cancellable', async () => {
  let release;
  const held = new Promise((done) => (release = done));
  let entered;
  const firstHeld = new Promise((done) => (entered = done));
  let calls = 0;
  await pages.a.route('**/api/age/request', async (route) => {
    if (++calls > 1) return route.continue();
    entered();
    await held;
    await route.abort();
  });
  const prove = async () => {
    const [popup] = await Promise.all([pages.a.waitForEvent('popup'), click(pages.a, '지갑으로 성인 증명')]);
    return popup;
  };
  // Count the wallet's announcements as the shop page receives them.
  await pages.a.evaluate(() => {
    window.nqReady = 0;
    window.addEventListener('message', (event) => { if (event.data?.type === 'nq-ready') window.nqReady++; });
  });
  const first = await prove();
  await firstHeld; // the first preparation is the held one
  await pages.a.waitForFunction(() => window.nqReady >= 1); // and the shop is now waiting on it
  const second = await prove();
  await second.getByTestId('requester').waitFor();
  assert.ok(first.isClosed());
  const failed = pages.a.waitForEvent('requestfailed');
  release(); // the first request's preparation fails only now
  await failed;
  const third = await prove();
  await third.getByTestId('requester').waitFor();
  assert.ok(second.isClosed(), 'only the newest wallet request stays open');
  await third.close();
  await pages.a.unroute('**/api/age/request');
});

test('a lost response or a stale row is repaired on screen', async () => {
  // The server applies the delivery, then the browser loses the answer.
  let applied;
  await pages.a.route('**/delivery', async (route) => {
    const sent = route.request();
    const { cookie, origin } = await sent.allHeaders();
    // Node cannot resolve *.localhost, so forward to the front door by address with the same Host.
    const answer = await http(5201, 'POST', new URL(sent.url()).pathname,
      { headers: { cookie, origin, host: 'shop-a.localhost:5201' }, body: sent.postDataJSON() });
    applied = answer.status;
    await route.abort();
  });
  const send = pages.a.getByRole('button', { name: '배송지 보내기' });
  assert.equal(await send.count(), 1);
  await viaWallet(pages.a, '배송지 보내기');
  await send.waitFor({ state: 'detached' });
  assert.equal(applied, 200, 'control: the server really did apply it');
  assert.equal(await pages.a.getByTestId('status').getAttribute('data-ok'), 'false');
  await pages.a.unroute('**/delivery');

  // Someone else uses up the views while this carrier tab still shows 0/3.
  await click(pages.carrier, '배송 목록');
  const headers = { 'x-operator-token': secrets.carrierOperatorToken };
  const { json } = await http(8084, 'GET', '/api/operator/shipments', { headers });
  const target = json.find((s) => s.status === 'IN_TRANSIT' && s.views === 0);
  const row = pages.carrier.getByRole('row').filter({ hasText: target.orderRef.slice(0, 8) });
  await row.getByRole('cell', { name: '0/3' }).waitFor();
  for (let i = 0; i < 3; i++) {
    assert.equal((await http(8084, 'POST', `/api/operator/shipments/${target.id}/reveal`, { headers, body: {} })).status, 200);
  }
  await row.getByRole('button', { name: '주소 열람' }).click();
  await expectStatus(pages.carrier, '열람 불가', false);
  await row.getByRole('cell', { name: '3/3' }).waitFor();
});

test('split key: a breached carrier opens nothing alone, but custodian access reads what is under the limit', async () => {
  const lab = pages.lab;
  const log = lab.getByTestId('log');
  await lab.getByLabel('배송업체 토큰').fill(secrets.carrierOperatorToken);
  await click(lab, 'DB와 열쇠 파일 훔치기');
  await expectStatus(lab, '주소가 열리지 않습니다');
  assert.match(await log.innerText(), /열쇠 조각 [1-9]\d*개, 주소 0건/);
  await click(lab, '접속 권한까지 훔쳐 가져가기');
  await expectStatus(lab, '한도 안의 요청은 내어 줍니다');
  // The honest limit of splitting the key. It also shows that the thief's decryption really works.
  assert.match(await log.innerText(), /암호문 ([1-9]\d*)건 중 \1건의 주소가 열림 [^\n]*CANARY-ADDR-001/);
  assert.equal((await http(8090, 'POST', '/api/release', { body: {} })).status, 401);
});

test('cold wallet: signs with no network, and the shop accepts the carried answer once', async () => {
  const coldContext = await browser.newContext();
  coldContext.setDefaultTimeout(20_000);
  const cold = await open(COLD, { ctx: coldContext });
  // While still online, the page's own policy refuses every way of asking a server that it controls.
  // That includes a script carrying the hash of the page's own script, which a hash alone would let out.
  const refused = await cold.evaluate(async () => {
    const violations = new Set();
    document.addEventListener('securitypolicyviolation', (event) =>
      violations.add(`${event.effectiveDirective} ${new URL(event.blockedURI).search}`));
    const element = (tag, attributes) => new Promise((done) => {
      const node = Object.assign(document.createElement(tag), attributes);
      node.onload = node.onerror = () => done();
      document.head.append(node);
      setTimeout(done, 2000);
    });
    const own = new TextEncoder().encode(document.querySelector('script').textContent);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', own));
    const integrity = `sha256-${btoa(String.fromCharCode(...digest))}`;
    await fetch('/?d=1').catch(() => {});
    await import('/assets/probe.js?d=2').catch(() => {});
    await element('script', { src: '/assets/probe.js?d=3' });
    await element('link', { rel: 'stylesheet', href: '/assets/probe.css?d=4' });
    await element('img', { src: '/probe.png?d=5' });
    await element('script', { src: '/assets/probe.js?d=6', integrity });
    await new Promise((done) => setTimeout(done, 200));
    return [...violations].sort();
  });
  assert.deepEqual(refused, ['connect-src ?d=1', 'img-src ?d=5', 'script-src-elem ?d=2', 'script-src-elem ?d=3',
    'script-src-elem ?d=6', 'style-src-elem ?d=4']);
  assert.equal((await http(5208, 'GET', '/assets/anything.js', { headers: { host: 'cold.localhost:5208' } })).status, 404);
  await coldContext.setOffline(true);

  await click(cold, '열쇠 만들기');
  await expectStatus(cold, '열쇠를 만들었습니다');
  await pages.wallet.getByLabel('가상 인물').selectOption('adult');
  await pages.wallet.getByLabel('발급 요청 코드').fill(await cold.getByLabel('발급 요청 코드').inputValue());
  await click(pages.wallet, '콜드월렛 자격증명 발급');
  await expectStatus(pages.wallet, '발급했습니다');
  await cold.getByLabel('자격증명 코드').fill(await pages.wallet.getByLabel('자격증명 코드').inputValue());
  await click(cold, '자격증명 저장');
  await expectStatus(cold, '저장했습니다');

  await click(pages.a, '요청 코드 만들기');
  await expectStatus(pages.a, '콜드월렛에 옮기세요');
  await cold.getByLabel('요청 코드', { exact: true }).fill(await pages.a.getByLabel('요청 코드').inputValue());
  await click(cold, '요청 확인');
  assert.equal(await cold.getByTestId('requester').innerText(), SHOP_A);
  await click(cold, '승인하고 서명');
  await expectStatus(cold, '서명했습니다');
  await pages.a.getByLabel('응답 코드').fill(await cold.getByLabel('응답 코드').inputValue());
  await click(pages.a, '응답 코드 제출');
  await expectStatus(pages.a, '콜드월렛 서명으로 성인 확인 완료');
  await click(pages.a, '응답 코드 제출');
  await expectStatus(pages.a, '대기 중인 요청이 없습니다', false);

  // A request that names someone else is not signed.
  await cold.getByLabel('요청 코드', { exact: true }).fill(Buffer.from(JSON.stringify({ aud: LAB, nonce: 'x' })).toString('base64url'));
  await click(cold, '요청 확인');
  await expectStatus(cold, '등록되지 않은 요청자', false);
  assert.equal(await cold.getByRole('button', { name: '승인하고 서명' }).count(), 0);
  await coldContext.close();
});

/** Asks a fictional telecom or bank, proving possession with a code. Returns who the provider saw asking. */
async function viaProvider(page, button, code) {
  const [popup] = await Promise.all([page.waitForEvent('popup'), click(page, button)]);
  await popup.getByLabel('소지 확인 코드').fill(code);
  const requester = await popup.getByTestId('requester').innerText();
  await click(popup, '확인');
  await expectStatus(page, '확인을 받았습니다');
  return requester;
}

async function relogin(page) {
  await click(page, '로그아웃');
  await expectStatus(page, '로그아웃');
  await click(page, '패스키로 로그인');
  await expectStatus(page, '로그인했습니다');
}

const wait = (ms) => new Promise((done) => setTimeout(done, ms));

/** Sends the headers and part of an order, and the rest only when asked. */
async function slowOrder(page) {
  const cookie = (await page.context().cookies(SHOP_A)).map((c) => `${c.name}=${c.value}`).join('; ');
  const payload = JSON.stringify({ item: 'mug' });
  const req = request({ host: '127.0.0.1', port: 8081, method: 'POST', path: '/api/orders', headers: {
    origin: SHOP_A, cookie,
    'content-type': 'application/json', 'content-length': Buffer.byteLength(payload) } });
  const status = new Promise((done, reject) => {
    req.on('response', (res) => { res.resume(); done(res.statusCode); });
    req.on('error', reject);
  });
  req.write(payload.slice(0, 4));
  await new Promise((sent) => setTimeout(sent, 500)); // let the server accept the headers
  return () => { req.end(payload.slice(4)); return status; };
}

test('recovery: second device, both factors, waiting period and cancel', async () => {
  const owner = pages.a;
  await relogin(owner);
  assert.equal(await viaProvider(owner, '통신사 연결', secrets.telecomOwnerCode), SHOP_A);
  await viaProvider(owner, '은행 계좌 연결', secrets.bankOwnerCode);
  await click(owner, '복구 수단 저장');
  await expectStatus(owner, '복구 수단을 저장');

  // The values the two shops store for the same phone and account have nothing in common.
  await relogin(pages.b);
  await viaProvider(pages.b, '통신사 연결', secrets.telecomOwnerCode);
  await viaProvider(pages.b, '은행 계좌 연결', secrets.bankOwnerCode);
  await click(pages.b, '복구 수단 저장');
  await expectStatus(pages.b, '복구 수단을 저장');
  const links = async (port) => Object.values((await http(port, 'GET', '/api/lab/dump')).json.recovery_links[0]);
  const [linkA, linkB] = [await links(8081), await links(8082)];
  assert.equal(linkA.length, 3);
  assert.deepEqual(linkA.filter((value) => linkB.includes(value)), []);

  // A device that already holds a passkey is refused instead of silently overwriting it.
  await owner.bringToFront(); // the browser only runs a passkey ceremony in the focused page
  await click(owner, '다른 기기의 패스키 추가');
  await expectStatus(owner, '이미 이 계정의 패스키', false);

  // First line of defence: a second device, which really works and can be revoked on its own.
  const items = owner.getByTestId('passkeys').getByRole('listitem');
  // Compare by ID: once there are two entries, each also shows a revoke button.
  const ids = async (list) => (await list.allInnerTexts()).map((text) => text.split('…')[0]);
  const before = await ids(items);
  assert.equal(before.length, 1);
  const second = await open(SHOP_A, { authenticator: true });
  await click(second, '다른 기기의 패스키 추가');
  await expectStatus(second, '패스키를 추가');
  const after = await ids(second.getByTestId('passkeys').getByRole('listitem'));
  assert.equal(after.length, 2);
  const [added] = after.filter((id) => !before.includes(id));
  await relogin(second); // only the new passkey is on this device
  assert.equal(await (await slowOrder(second))(), 200); // control: a slow body alone is fine
  const heldBack = await slowOrder(second);
  // Keep the page from touching this session after the revocation: only the held-back request may.
  await second.route(/\/api\/(recovery|passkeys)$/, (route) => route.abort());
  await second.getByRole('listitem').filter({ hasText: added }).getByRole('button', { name: '폐기' }).click();
  await expectStatus(second, '패스키를 폐기');
  // It revoked the passkey it had signed in with, so that session is over too,
  // including a request that was already on its way.
  assert.equal(await heldBack(), 401);
  await second.unroute(/\/api\/(recovery|passkeys)$/);
  assert.equal(await second.evaluate(async () => (await fetch('/api/me')).status), 401);
  await second.reload();
  await click(second, '패스키로 로그인');
  await expectStatus(second, '로그인 거부', false);
  await second.close();
  await owner.reload();
  await click(owner, '패스키로 로그인');
  await expectStatus(owner, '로그인했습니다');
  const lastRemoval = await owner.evaluate(async () => {
    const [id] = await (await fetch('/api/passkeys')).json();
    const response = await fetch('/api/passkeys/remove', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id }),
    });
    return [response.status, (await response.json()).error];
  });
  assert.deepEqual(lastRemoval, [409, 'last_passkey']);

  // The attacker has leaked data, takes over the phone line and opens a new account in the victim's name.
  const log = pages.lab.getByTestId('log');
  await pages.lab.getByLabel('통신사 운영 토큰').fill(secrets.telecomOperatorToken);
  await pages.lab.getByLabel('은행 운영 토큰').fill(secrets.bankOperatorToken);
  const steal = async (button, label) => {
    await click(pages.lab, button);
    await log.filter({ hasText: `[${label}]` }).waitFor();
    return (await log.innerText()).match(new RegExp(`\\[${label}\\][^\\n]*: (\\S+)`))[1];
  };
  const sim = await steal('유심 가로채기', '유심 가로채기');
  const newAccount = await steal('내 명의로 새 계좌 만들기', '명의도용 새 계좌');

  const attackerContext = await browser.newContext();
  attackerContext.setDefaultTimeout(20_000);
  const attacker = await open(SHOP_A, { authenticator: true, ctx: attackerContext });
  await viaProvider(attacker, '통신사 본인확인', sim);
  await viaProvider(attacker, '등록 계좌 확인', newAccount);
  await click(attacker, '복구 신청');
  await expectStatus(attacker, '복구 거부', false);

  // Now the registered bank account is compromised too: the request is accepted, but it only waits.
  const bank = await steal('등록 계좌까지 탈취', '은행 계정 탈취');
  await viaProvider(attacker, '통신사 본인확인', sim);
  await viaProvider(attacker, '등록 계좌 확인', bank);
  await click(attacker, '복구 신청');
  await expectStatus(attacker, '복구를 신청했습니다');
  await click(attacker, '패스키로 로그인');
  await expectStatus(attacker, '로그인 거부', false);
  // A second request while one is waiting is refused before any passkey is created.
  await viaProvider(attacker, '통신사 본인확인', sim);
  await viaProvider(attacker, '등록 계좌 확인', bank);
  const filed = [];
  attacker.on('request', (request) => { if (request.url().endsWith('/api/recovery/finish')) filed.push(request.url()); });
  await click(attacker, '복구 신청');
  await expectStatus(attacker, '이미 대기 중', false);
  assert.deepEqual(filed, []); // refused at the options step, so the device never made a passkey

  await relogin(owner);
  await owner.getByTestId('recovery-warning').waitFor();
  await click(owner, '복구 취소 (내가 아닙니다)');
  await expectStatus(owner, '복구를 취소');
  await wait(16_000);
  await click(attacker, '패스키로 로그인');
  await expectStatus(attacker, '로그인 거부', false);
  await attackerContext.close();

  // A device that still holds the passkey cannot make a recovery one, and giving up frees the reservation.
  await click(owner, '로그아웃');
  await expectStatus(owner, '로그아웃');
  await viaProvider(owner, '통신사 본인확인', secrets.telecomOwnerCode);
  await viaProvider(owner, '등록 계좌 확인', secrets.bankOwnerCode);
  await owner.bringToFront();
  await click(owner, '복구 신청');
  await expectStatus(owner, '이미 이 계정의 패스키', false);
  await click(owner, '패스키로 로그인');
  await expectStatus(owner, '로그인했습니다');

  // The real owner who lost every device: same two factors, wait, then in. The old passkey stops working.
  const newPhoneContext = await browser.newContext();
  newPhoneContext.setDefaultTimeout(20_000);
  const newPhone = await open(SHOP_A, { authenticator: true, ctx: newPhoneContext });
  await viaProvider(newPhone, '통신사 본인확인', secrets.telecomOwnerCode);
  await viaProvider(newPhone, '등록 계좌 확인', secrets.bankOwnerCode);
  await click(newPhone, '복구 신청');
  await expectStatus(newPhone, '복구를 신청했습니다');
  await click(newPhone, '패스키로 로그인');
  await expectStatus(newPhone, '로그인 거부', false);
  await wait(16_000);
  await click(newPhone, '패스키로 로그인');
  await expectStatus(newPhone, '로그인했습니다');
  await newPhone.getByText('alpha-user 님').waitFor();
  await newPhoneContext.close();
  // The old device was still signed in. Its passkey is gone, so its session is too.
  assert.equal(await owner.evaluate(async () => (await fetch('/api/me')).status), 401);
  await owner.reload();
  await click(owner, '패스키로 로그인');
  await expectStatus(owner, '로그인 거부', false);
});

test('providers: values differ per shop, codes are checked, strangers and lab routes are refused', async () => {
  const attest = (body) => http(8085, 'POST', '/api/attest', { body });
  const subject = async (audience) => {
    const { json } = await attest({ code: secrets.telecomOwnerCode, audience, nonce: 'n' });
    return JSON.parse(Buffer.from(json.token.split('.')[1], 'base64url')).sub;
  };
  assert.equal(await subject(SHOP_A), await subject(SHOP_A));
  assert.notEqual(await subject(SHOP_A), await subject(SHOP_B));
  assert.equal((await attest({ code: 'wrong', audience: SHOP_A, nonce: 'n' })).status, 401);
  assert.equal((await attest({ code: secrets.telecomOwnerCode, audience: LAB, nonce: 'n' })).status, 400);
  assert.equal((await http(8085, 'POST', '/api/hijack', { body: {} })).status, 401);
  const front = { host: 'telecom.localhost:5206' };
  assert.equal((await http(5206, 'POST', '/api/hijack', { headers: front, body: {} })).status, 404);
  assert.equal((await http(5206, 'POST', '/api/open-account', { headers: front, body: {} })).status, 404);

  const [popup] = await Promise.all([
    pages.lab.waitForEvent('popup'),
    pages.lab.evaluate(() => {
      const target = 'http://telecom.localhost:5206';
      const opened = window.open(`${target}/?request=1`, 'relay-provider', 'width=480,height=720');
      window.addEventListener('message', (event) => {
        if (event.source === opened && event.data?.type === 'nq-ready') {
          opened.postMessage({ type: 'nq-recovery', nonce: 'relayed', requestId: 'relayed' }, target);
        }
      });
    }),
  ]);
  assert.equal(await popup.getByTestId('requester').innerText(), LAB);
  assert.equal(await popup.getByRole('button', { name: '확인' }).count(), 0);
  await popup.close();
});

test('the front door hides lab endpoints on shop origins and survives a malformed request', async () => {
  const shop = { host: 'shop-a.localhost:5201' };
  for (const path of ['/api/lab/dump', '/api/l%61b/dump']) {
    assert.equal((await http(5201, 'GET', path, { headers: shop })).status, 404, path);
  }
  assert.equal((await http(5201, 'POST', '/api/legacy/recover', { headers: shop, body: {} })).status, 404);
  assert.equal((await http(5201, 'GET', '//', { headers: shop })).status, 400);
  assert.equal((await http(5201, 'GET', '/', { headers: shop })).status, 200, 'still running');
});

test('the body limit also applies to chunked requests without Content-Length', async () => {
  const send = (size) => new Promise((done, reject) => {
    const req = request({ host: '127.0.0.1', port: 8083, method: 'POST', path: '/api/revoke', headers: { 'content-type': 'application/json' } },
      (res) => { res.resume(); done(res.statusCode); });
    req.on('error', reject);
    req.write(`{"personaId":"${'x'.repeat(size)}"`); // written before end(), so Node uses chunked encoding
    req.end('}');
  });
  assert.equal(await send(10), 401, 'control: a small chunked body is read, then refused for the missing token');
  assert.equal(await send(100_000), 400);
});

test('the plaintext address was never written to any service file or log', async () => {
  await browser.close();
  await stopStack(); // open database files are locked, so read them only after shutdown
  const walk = (dir) => readdirSync(dir, { withFileTypes: true })
    .flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]));
  const files = walk(data).map((path) => ({ path, content: readFileSync(path) }));
  const has = (service, text) => files.some((f) => f.path.includes(service) && f.content.includes(Buffer.from(text)));
  // Controls: the search really does see what the databases hold.
  assert.ok(has('shop-a', 'alpha-user'), 'control: shop database is readable');
  assert.ok(has('carrier', 'http://shop-a.localhost:5201'), 'control: carrier database is readable');
  for (const { path, content } of files) {
    for (const encoding of ['utf8', 'utf16le']) {
      assert.ok(!content.includes(Buffer.from(CANARY, encoding)), `plaintext address found in ${path}`);
    }
  }
});
