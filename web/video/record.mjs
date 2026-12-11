// Records the demo as a captioned video: runs the real stack on a throwaway data directory, drives it with Edge
// and composes screenshots of the pages (what is shown is what the app answered; nothing is mocked).
//   NQ_FFMPEG=<path to ffmpeg>  npm --prefix web run video
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const outDir = join(root, 'video');
const output = join(outDir, 'nulveriq-demo.mp4');
const ffmpeg = process.env.NQ_FFMPEG ?? 'ffmpeg';

const SHOP_A = 'http://shop-a.localhost:5201';
const SHOP_B = 'http://shop-b.localhost:5202';
const WALLET = 'http://wallet.localhost:5203';
const CARRIER = 'http://carrier.localhost:5204';
const LAB = 'http://lab.localhost:5205';
const COLD = 'http://cold.localhost:5208';

const MAIN = { width: 960, height: 600 };
const POPUP = { width: 460, height: 600 };
const SCALE = 1.24; // page CSS pixels to video pixels

const wait = (ms) => new Promise((done) => setTimeout(done, ms));

if (spawnSync(ffmpeg, ['-version']).status !== 0) {
  console.error('ffmpeg 를 찾을 수 없습니다. NQ_FFMPEG 에 실행 파일 경로를 지정하세요.');
  process.exit(1);
}

// ---------------------------------------------------------------- stack and browser
const data = mkdtempSync(join(tmpdir(), 'nq-video-'));
const framesDir = mkdtempSync(join(tmpdir(), 'nq-frames-'));
const stack = spawn(process.execPath, [join(root, 'scripts', 'start.mjs')], {
  env: { ...process.env, NQ_DEMO_DATA: data, NQ_STOP_ON_STDIN_END: '1', NQ_RECOVERY_DELAY: 'PT15S', NQ_ZK_SLOT_SECONDS: '600' },
  stdio: ['pipe', 'pipe', 'pipe'],
});
let browser;

async function stopStack() {
  if (stack.exitCode !== null || stack.signalCode !== null) return;
  const exited = new Promise((done) => stack.once('exit', done));
  stack.stdin.end();
  const force = setTimeout(() => {
    if (process.platform === 'win32') spawnSync('taskkill', ['/pid', String(stack.pid), '/t', '/f']);
    else stack.kill('SIGKILL');
  }, 20_000);
  await exited;
  clearTimeout(force);
  await wait(1500);
}

// ---------------------------------------------------------------- composing frames
const frames = [];
let composer;
const scene = { chapter: '', caption: '', windows: [], badge: null, cursor: { x: 960, y: 900 }, ripple: false, card: null };

const STAGE = `<!doctype html><meta charset="utf-8"><style>
  * { box-sizing: border-box; margin: 0; }
  [hidden] { display: none !important; } /* the card sets its own display, which would otherwise win */
  body { width: 1920px; height: 1080px; overflow: hidden; background: #0f1420; color: #fff; font-family: 'Malgun Gothic', sans-serif; }
  header { height: 92px; display: flex; align-items: center; justify-content: space-between; padding: 0 60px; }
  #chapter { font-size: 34px; font-weight: 700; }
  .brand { font-size: 22px; color: #8fa2c8; letter-spacing: 2px; }
  #windows { position: absolute; top: 92px; left: 0; width: 1920px; display: flex; justify-content: center; gap: 30px; }
  .window { background: #fff; border-radius: 12px; overflow: hidden; box-shadow: 0 0 0 1px #ffffff30; }
  .bar { height: 44px; background: #e6e9ef; color: #222; font-size: 19px; display: flex; align-items: center; padding: 0 16px; gap: 14px; }
  .url { background: #fff; border-radius: 8px; padding: 3px 14px; font-family: Consolas, monospace; }
  .tag { color: #555; }
  .tag.attack { color: #b3261e; font-weight: 700; }
  .window img { display: block; }
  #badge { position: absolute; left: 50%; transform: translateX(-50%); bottom: 196px; width: max-content; max-width: 1640px;
    padding: 16px 30px; border-radius: 14px; font-size: 27px; line-height: 1.5; box-shadow: 0 10px 40px #000a; z-index: 3; }
  #badge.ok { background: #10632b; }  #badge.bad { background: #a8201a; }
  #badge pre { font: 21px/1.6 'Malgun Gothic', sans-serif; white-space: pre-wrap; word-break: break-all; margin-top: 8px;
    background: #0006; border-radius: 8px; padding: 10px 16px; }
  footer { position: absolute; bottom: 0; left: 0; width: 1920px; height: 180px; display: flex; align-items: center;
    justify-content: center; padding: 0 90px; text-align: center; font-size: 36px; line-height: 1.55; word-break: keep-all; white-space: pre-line; }
  #cursor { position: absolute; width: 34px; height: 34px; z-index: 5; }
  #ripple { position: absolute; width: 70px; height: 70px; border: 5px solid #ffb300; border-radius: 50%; z-index: 4; }
  #card { position: absolute; inset: 0; background: #0f1420; z-index: 10; display: flex; flex-direction: column; align-items: center;
    justify-content: center; text-align: center; gap: 28px; padding: 0 120px; word-break: keep-all; }
  #card h1 { font-size: 66px; } #card h2 { font-size: 34px; color: #8fa2c8; font-weight: 400; }
  #card ul { list-style: none; font-size: 32px; line-height: 2; padding: 0; text-align: left; }
  #card p { font-size: 25px; color: #8fa2c8; }
</style>
<header><div id="chapter"></div><div class="brand">NULVERIQ · 개념 검증 데모</div></header>
<div id="windows"></div><div id="badge" hidden></div><footer id="caption"></footer>
<div id="ripple" hidden></div>
<svg id="cursor" viewBox="0 0 24 24"><path d="M4 2l16 11-7 1 4 7-3 1.5-4-7-6 5z" fill="#fff" stroke="#000" stroke-width="1.4"/></svg>
<div id="card" hidden></div>`;

async function frame(seconds) {
  await composer.evaluate(async ({ scene }) => {
    const $ = (id) => document.getElementById(id);
    const el = (tag, className, text) => Object.assign(document.createElement(tag), { className: className ?? '', textContent: text ?? '' });
    $('chapter').textContent = scene.chapter;
    $('caption').textContent = scene.caption;
    const key = scene.windows.map((w) => w.id).join();
    if ($('windows').dataset.key !== key) {
      $('windows').dataset.key = key;
      $('windows').replaceChildren(...scene.windows.map((w) => {
        const box = el('div', 'window');
        box.style.width = `${w.width}px`;
        const bar = el('div', 'bar');
        bar.append(el('span', 'url', w.url), el('span', w.attack ? 'tag attack' : 'tag', w.tag));
        const img = el('img');
        img.width = w.width;
        img.height = w.height;
        img.src = w.src;
        box.append(bar, img);
        return box;
      }));
      await Promise.all([...document.images].map((img) => img.decode()));
    }
    const badge = $('badge');
    badge.hidden = !scene.badge;
    if (scene.badge) {
      badge.className = scene.badge.ok ? 'ok' : 'bad';
      badge.replaceChildren(el('div', '', scene.badge.text));
      if (scene.badge.lines) badge.append(el('pre', '', scene.badge.lines));
    }
    $('cursor').style.left = `${scene.cursor.x}px`;
    $('cursor').style.top = `${scene.cursor.y}px`;
    $('ripple').hidden = !scene.ripple;
    $('ripple').style.left = `${scene.cursor.x - 35}px`;
    $('ripple').style.top = `${scene.cursor.y - 35}px`;
    const card = $('card');
    card.hidden = !scene.card;
    if (scene.card) {
      card.replaceChildren(el('h1', '', scene.card.title));
      if (scene.card.subtitle) card.append(el('h2', '', scene.card.subtitle));
      if (scene.card.items) {
        const list = el('ul');
        list.append(...scene.card.items.map((item) => el('li', '', item)));
        card.append(list);
      }
      if (scene.card.note) card.append(el('p', '', scene.card.note));
    }
  }, { scene });
  const file = `f${String(frames.length).padStart(5, '0')}.jpg`;
  await composer.screenshot({ path: join(framesDir, file), type: 'jpeg', quality: 92 });
  frames.push({ file, seconds });
}

async function card(content, seconds) {
  scene.card = content;
  await frame(seconds);
  scene.card = null;
}

let shot = 0;
const info = new Map(); // page -> { tag, attack }
const label = (page, tag, attack = false) => info.set(page, { tag, attack });

/** Takes fresh screenshots of the pages on screen. */
async function show(...pages) {
  scene.windows = [];
  for (const page of pages) {
    const size = page.viewportSize();
    const image = await page.screenshot({ type: 'jpeg', quality: 90 });
    scene.windows.push({
      id: ++shot, page, url: new URL(page.url()).host, ...info.get(page),
      width: Math.round(size.width * SCALE), height: Math.round(size.height * SCALE),
      src: `data:image/jpeg;base64,${image.toString('base64')}`,
    });
  }
}

const serialisable = () => scene.windows.forEach((w) => delete w.page);

/** Explains what is on screen and keeps it there long enough to read. */
async function say(caption, extra = 0) {
  scene.caption = caption;
  await frame(Math.max(2.2, caption.length / 14) + extra);
}

const center = (target) => target.evaluate((node) => node.scrollIntoView({ block: 'center' }));

/** Moves the pointer to a control on the first of the given pages, so the viewer sees what is pressed. */
async function point(page, target, others = []) {
  await center(target);
  scene.badge = null;
  const pages = [...others, page];
  await show(...pages);
  const box = await target.boundingBox();
  const widths = scene.windows.map((w) => w.width);
  const index = pages.indexOf(page);
  const left = (1920 - widths.reduce((a, b) => a + b, 0) - 30 * (widths.length - 1)) / 2
    + widths.slice(0, index).reduce((a, b) => a + b + 30, 0);
  const to = { x: left + (box.x + box.width / 2) * SCALE, y: 92 + 44 + (box.y + box.height / 2) * SCALE };
  const from = { ...scene.cursor };
  serialisable();
  for (let step = 1; step <= 10; step++) {
    const t = step / 10;
    const ease = t * t * (3 - 2 * t);
    scene.cursor = { x: from.x + (to.x - from.x) * ease, y: from.y + (to.y - from.y) * ease };
    await frame(0.05);
  }
}

async function ripple() {
  scene.ripple = true;
  await frame(0.3);
  scene.ripple = false;
}

const button = (page, name) => page.getByRole('button', { name, exact: true }).first();

async function press(page, name, { others = [], caption } = {}) {
  if (caption !== undefined) scene.caption = caption;
  const target = typeof name === 'string' ? button(page, name) : name;
  await point(page, target, others);
  await ripple();
  await target.click();
}

async function type(page, target, value, { others = [] } = {}) {
  await point(page, target, others);
  await target.fill(value);
  await show(...others, page);
  serialisable();
  await frame(0.8);
}

const statusOf = async (page, text) => {
  const status = page.getByTestId('status');
  await status.filter({ hasText: text }).waitFor();
  return { text: await status.innerText(), ok: (await status.getAttribute('data-ok')) === 'true' };
};

/** Shows what the page answered. */
async function result(page, expected, caption, { others = [], lines, extra = 0 } = {}) {
  const status = await statusOf(page, expected);
  await wait(150);
  await show(...others, page);
  serialisable();
  scene.badge = { ...status, lines };
  await say(caption ?? scene.caption, 0.8 + extra);
}

/** Off camera. */
async function quietly(page, name, expected) {
  await button(page, name).click();
  if (expected) await statusOf(page, expected);
}

async function popupFrom(page, name, tag, caption) {
  if (caption !== undefined) scene.caption = caption;
  await point(page, button(page, name));
  await ripple();
  const [popup] = await Promise.all([page.waitForEvent('popup'), button(page, name).click()]);
  await popup.setViewportSize(POPUP);
  label(popup, tag);
  await popup.getByTestId('requester').waitFor();
  return popup;
}

let walletExplained = false;

async function viaWallet(page, name, caption) {
  const popup = await popupFrom(page, name, '지갑 확인 창', caption);
  await show(page, popup);
  serialisable();
  if (!walletExplained) await say('지갑은 브라우저가 알려 주는 실제 요청 주소를 보여 줍니다. 사용자가 확인하고 승인합니다.');
  else await frame(1.8);
  walletExplained = true;
  scene.caption = caption;
  await press(popup, '승인', { others: [page] });
}

/** A fictional telecom or bank confirms possession with a code. */
async function viaProvider(page, name, code, { visible = true } = {}) {
  if (!visible) {
    const [popup] = await Promise.all([page.waitForEvent('popup'), button(page, name).click()]);
    await popup.getByLabel('소지 확인 코드').fill(code);
    await click(popup, '확인');
    await statusOf(page, '확인을 받았습니다');
    return;
  }
  const popup = await popupFrom(page, name, '가짜 통신사');
  const input = popup.getByLabel('소지 확인 코드');
  await input.evaluate((node) => { node.type = 'password'; });
  await input.fill(code);
  await press(popup, '확인', { others: [page] });
  await statusOf(page, '확인을 받았습니다');
}

const click = (page, name) => button(page, name).click();

const logOf = async (page) => (await page.getByTestId('log').innerText()).split('\n').filter(Boolean);

/** A lab action: the answer is the status line plus the lines it added to the result log. */
async function lab(page, name, expected, caption, extra = 0) {
  const before = (await logOf(page)).length;
  await press(page, name, { caption });
  await statusOf(page, expected);
  const added = (await logOf(page)).slice(before).join('\n');
  await result(page, expected, caption, { lines: added || undefined, extra });
}

const secretInput = async (page, ariaLabel, value) => {
  const input = page.getByLabel(ariaLabel);
  await input.evaluate((node) => { node.type = 'password'; });
  await input.fill(value);
};

// ---------------------------------------------------------------- the story
async function story(secrets) {
  const context = await browser.newContext({ viewport: MAIN, deviceScaleFactor: 1.5 });
  context.setDefaultTimeout(20_000);
  const open = async (url, tag, { ctx = context, authenticator = false, attack = false } = {}) => {
    const page = await ctx.newPage();
    if (authenticator) {
      const cdp = await ctx.newCDPSession(page);
      await cdp.send('WebAuthn.enable');
      await cdp.send('WebAuthn.addVirtualAuthenticator', {
        options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
      });
    }
    await page.goto(url);
    label(page, tag, attack);
    return page;
  };

  await card({
    title: 'Prove More. Reveal Less.',
    subtitle: '개인정보가 유출돼도, 아는 것만으로는 권한이 되지 않게',
    items: ['① 패스키 로그인   ② 성인 증명   ③ 배송지 암호화   ④ 유출 공격', '⑤ 계정 복구   ⑥ 영지식 증명   ⑦ 열쇠 나누기   ⑧ 콜드월렛'],
    note: '인물·기업·데이터는 모두 가상이며, 패스키는 시험용 가상 인증기를 씁니다. 감사받은 보안 제품이 아닙니다.',
  }, 7);

  // 1. passkey
  scene.chapter = '① 비밀번호 없는 로그인';
  const wallet = await open(WALLET, '사용자 지갑');
  scene.caption = '먼저 지갑이 가상 발급기관에서 자격증명을 받습니다.';
  await press(wallet, '발급받기');
  await result(wallet, '2개를 발급');

  const a = await open(SHOP_A, '판매자 A', { authenticator: true });
  scene.caption = '판매자에는 별명과 패스키로 가입합니다. 이름·전화번호·생년월일을 받지 않습니다.';
  await type(a, a.getByLabel('별명'), 'alpha-user');
  await press(a, '패스키로 가입');
  await result(a, '가입했습니다');
  await quietly(a, '로그아웃', '로그아웃');
  await press(a, '패스키로 로그인', { caption: '로그인은 기기에만 있는 열쇠의 서명으로 합니다.' });
  await result(a, '로그인했습니다');
  await quietly(a, '로그아웃', '로그아웃');
  await press(a, '방금 로그인 응답 재전송', { caption: '방금 보낸 로그인 응답을 누가 가로채 다시 보내면?' });
  await result(a, '로그인 거부', '한 번 쓴 응답은 다시 통하지 않습니다.');
  await quietly(a, '패스키로 로그인', '로그인했습니다');
  const b = await open(SHOP_B, '판매자 B', { authenticator: true });
  await b.getByLabel('별명').fill('beta-user');
  await quietly(b, '패스키로 가입', '가입했습니다');

  // 2. age proof
  scene.chapter = '② 생년월일 없이 성인 증명';
  await press(a, '와인 (성인 전용, 가상) 주문', { caption: '성인 전용 상품은 증명 없이는 주문할 수 없습니다.' });
  await result(a, '성인 증명이 먼저');
  await viaWallet(a, '지갑으로 성인 증명', '지갑으로 성인임을 증명합니다.');
  await result(a, '성인 확인 완료', '판매자가 받는 개인 항목은 "19세 이상" 하나뿐입니다. 이름도 생년월일도 넘어가지 않습니다.');
  await press(a, '방금 증명 재전송', { caption: '가로챈 증명을 다시 보내면?' });
  await result(a, 'nonce가 다릅니다', '요청마다 새 번호를 쓰므로 재사용할 수 없습니다.');

  // 3. delivery
  scene.chapter = '③ 판매자는 주소를 모릅니다';
  await press(a, '와인 (성인 전용, 가상) 주문', { caption: '이제 주문이 됩니다.' });
  await result(a, '주문했습니다');
  await viaWallet(a, '배송지 보내기', '배송지는 지갑에서 암호화해서 보냅니다.');
  await result(a, '전달했습니다', '판매자는 암호문을 전달만 합니다. 열 수 있는 열쇠가 없습니다.');
  const carrier = await open(CARRIER, '배송업체 담당자');
  await secretInput(carrier, '담당자 토큰', secrets.carrierOperatorToken);
  await press(carrier, '배송 목록', { caption: '배송업체 담당자만 필요한 때에 주소를 봅니다.' });
  await statusOf(carrier, '완료');
  await press(carrier, '주소 열람');
  await carrier.getByTestId('address').filter({ hasText: 'CANARY' }).waitFor();
  await center(carrier.getByTestId('address'));
  await show(carrier);
  serialisable();
  await say('열람은 횟수가 제한되고 기록됩니다.', 1);
  await press(carrier, '배송 완료', { caption: '배송이 끝나면 열람이 닫힙니다.' });
  await carrier.getByRole('cell', { name: 'DELIVERED' }).waitFor();
  await press(carrier, '주소 열람');
  await result(carrier, '열람 불가');

  // 4. leak
  scene.chapter = '④ DB가 통째로 유출된다면';
  const attacker = await open(LAB, '공격자 실험실', { attack: true });
  await press(attacker, 'DB 유출', { caption: '두 판매자의 DB 전체가 공격자에게 넘어갔다고 가정합니다.' });
  await statusOf(attacker, '가져왔습니다');
  await result(attacker, '가져왔습니다');
  await lab(attacker, '기존 방식 계정 탈취', '기존 방식은 뚫렸습니다', '비교용 "기존 방식" 계정은 전화번호와 생년월일만 알면 넘어갑니다.', 1.5);
  await lab(attacker, '패스키 계정 위조 로그인', '패스키 계정은 막혔습니다', '패스키 계정은 유출된 공개키로 로그인할 수 없습니다. 개인 열쇠가 서버에 없기 때문입니다.');
  await lab(attacker, '다른 사이트에서 패스키 요청', '브라우저가 차단', '가짜 사이트가 판매자의 패스키를 요청해도 브라우저가 막습니다.');
  await lab(attacker, '두 DB 결합', '결합 결과', '두 DB를 맞대도 패스키 계정 데이터에는 공통 값이 없습니다. (시각·IP 같은 단서는 남을 수 있습니다)', 1.5);

  // 5. recovery
  scene.chapter = '⑤ 기기를 잃었을 때의 계정 복구';
  await quietly(a, '로그아웃', '로그아웃');
  await quietly(a, '패스키로 로그인', '로그인했습니다');
  await a.bringToFront();
  scene.caption = '미리 통신사와 은행 계좌를 등록해 둡니다. (둘 다 가짜 서비스)';
  await viaProvider(a, '통신사 연결', secrets.telecomOwnerCode);
  await viaProvider(a, '은행 계좌 연결', secrets.bankOwnerCode, { visible: false });
  await press(a, '복구 수단 저장');
  await result(a, '복구 수단을 저장', '판매자는 전화번호나 계좌번호가 아니라, 판매자마다 다른 식별값만 저장합니다.');

  await secretInput(attacker, '통신사 운영 토큰', secrets.telecomOperatorToken);
  await secretInput(attacker, '은행 운영 토큰', secrets.bankOperatorToken);
  const stolenCode = async (name, labelText, caption) => {
    await lab(attacker, name, '성공했다고 가정', caption);
    return (await attacker.getByTestId('log').innerText()).match(new RegExp(`\\[${labelText}\\][^\\n]*: (\\S+)`))[1];
  };
  const sim = await stolenCode('유심 가로채기', '유심 가로채기', '공격자가 유심을 가로챘다고 가정합니다.');
  const newAccount = await stolenCode('내 명의로 새 계좌 만들기', '명의도용 새 계좌', '유출 정보로 내 명의의 새 계좌까지 만들었습니다.');

  const thiefContext = await browser.newContext({ viewport: MAIN, deviceScaleFactor: 1.5 });
  thiefContext.setDefaultTimeout(20_000);
  const thief = await open(SHOP_A, '공격자의 기기', { ctx: thiefContext, authenticator: true, attack: true });
  scene.caption = '공격자가 자기 기기에서 계정 복구를 시도합니다.';
  await viaProvider(thief, '통신사 본인확인', sim);
  await viaProvider(thief, '등록 계좌 확인', newAccount, { visible: false });
  await press(thief, '복구 신청');
  await result(thief, '복구 거부', '새로 만든 계좌는 "등록해 둔 계좌"가 아니므로 거부됩니다.');

  const bank = await stolenCode('등록 계좌까지 탈취', '은행 계정 탈취', '더 나아가 등록해 둔 계좌까지 뺏겼다면?');
  await viaProvider(thief, '통신사 본인확인', sim, { visible: false });
  await viaProvider(thief, '등록 계좌 확인', bank, { visible: false });
  await press(thief, '복구 신청', { caption: '두 가지가 모두 넘어가면 신청은 접수됩니다. 하지만 바로 열리지 않습니다.' });
  await result(thief, '복구를 신청했습니다');
  await press(thief, '패스키로 로그인');
  await result(thief, '로그인 거부', '대기 시간 동안에는 로그인할 수 없습니다.');

  await a.bringToFront();
  await quietly(a, '로그아웃', '로그아웃');
  await quietly(a, '패스키로 로그인', '로그인했습니다');
  await a.getByTestId('recovery-warning').waitFor();
  await press(a, '복구 취소 (내가 아닙니다)', { caption: '그사이 원래 주인이 로그인하면 경고를 보고 취소할 수 있습니다.' });
  await result(a, '복구를 취소', '단, 주인이 대기 시간 안에 알아차리지 못하면 이 복구는 열립니다.', { extra: 1 });
  await card({ title: '대기 시간이 지난 뒤', subtitle: '데모는 15초, 실제 서비스라면 하루 정도를 가정합니다' }, 2.5);
  await wait(16_000);
  await thief.bringToFront();
  await press(thief, '패스키로 로그인', { caption: '취소된 복구는 시간이 지나도 열리지 않습니다.' });
  await result(thief, '로그인 거부');
  await thiefContext.close();

  // 6. zero knowledge
  scene.chapter = '⑥ 연구: 영지식 성인 증명';
  await wallet.bringToFront();
  await wallet.getByLabel('가상 인물').selectOption('adult2');
  await quietly(wallet, '영지식 자격증명 받기', '영지식 자격증명을 받았습니다');
  await wallet.getByLabel('가상 인물').selectOption('adult');
  await press(wallet, '영지식 자격증명 받기', { caption: '지금까지의 증명은 발급자와 판매자가 기록을 맞대면 누구인지 드러납니다. 이를 줄이는 방식입니다.' });
  await result(wallet, '영지식 자격증명을 받았습니다');
  await a.bringToFront();
  await viaWallet(a, '영지식 증명으로 성인 확인', '자격증명 한 장으로, 볼 때마다 새로 섞은 증명을 만듭니다.');
  await result(a, '영지식 증명으로 성인 확인 완료');
  await viaWallet(b, '영지식 증명으로 성인 확인', '같은 자격증명을 다른 판매자에게도 씁니다.');
  await result(b, '영지식 증명으로 성인 확인 완료');
  await attacker.bringToFront();
  await quietly(attacker, 'DB 유출', '가져왔습니다');
  await secretInput(attacker, '발급자 토큰', secrets.issuerOperatorToken);
  await lab(attacker, '기록 맞대기', '맞춰 봤습니다', '발급자와 판매자가 기록을 맞대면: 기존 증명은 누구인지 나오고, 영지식 증명은 서명이 일치하지 않습니다.', 4);
  scene.caption = '';
  await say('다만 만료 시각은 모두에게 같게 보이고, 기기에 묶이지 않아 복사본도 만료까지 쓸 수 있습니다.', 1);
  await lab(attacker, '성인 자격증명 폐기', '폐기했습니다', '발급자가 자격증명을 폐기합니다.');
  await a.bringToFront();
  await viaWallet(a, '지갑으로 성인 증명', '폐기된 자격증명으로 다시 증명하면?');
  await result(a, '폐기된 자격증명', '기존 방식의 증명은 바로 거부됩니다. (영지식 쪽은 만료 때 적용됩니다)');

  // 7. split key
  scene.chapter = '⑦ 연구: 열쇠 나누기';
  await quietly(a, '머그컵 주문', '주문했습니다');
  const [popup] = await Promise.all([a.waitForEvent('popup'), click(a, '배송지 보내기')]);
  await popup.getByTestId('requester').waitFor();
  await click(popup, '승인');
  await statusOf(a, '전달했습니다');
  await attacker.bringToFront();
  await secretInput(attacker, '배송업체 토큰', secrets.carrierOperatorToken);
  await lab(attacker, 'DB와 열쇠 파일 훔치기', '주소가 열리지 않습니다', '배송 열쇠를 두 곳에 나눴습니다. 배송업체의 DB와 열쇠 파일을 훔쳐도 주소는 열리지 않습니다.', 1.5);
  await lab(attacker, '접속 권한까지 훔쳐 가져가기', '내어 줍니다', '한계: 보관소 접속 권한까지 새면 열립니다. 보관소는 속도를 제한하고 기록할 뿐입니다.', 3);

  // 8. cold wallet
  scene.chapter = '⑧ 연구: 콜드월렛';
  const coldContext = await browser.newContext({ viewport: MAIN, deviceScaleFactor: 1.5 });
  coldContext.setDefaultTimeout(20_000);
  const cold = await open(COLD, '콜드월렛 · 네트워크 끊김', { ctx: coldContext });
  await coldContext.setOffline(true);
  await press(cold, '열쇠 만들기', { caption: '네트워크를 끊은 화면에서 서명 열쇠를 만듭니다. 열쇠는 밖으로 나가지 않습니다.' });
  await result(cold, '열쇠를 만들었습니다');
  const request = await cold.getByLabel('발급 요청 코드').inputValue();
  await wallet.bringToFront();
  await wallet.getByLabel('가상 인물').selectOption('adult');
  scene.caption = '네트워크 대신 코드를 사람이 옮깁니다. 공개키를 보내 자격증명을 받습니다.';
  await type(wallet, wallet.getByLabel('발급 요청 코드'), request);
  await press(wallet, '콜드월렛 자격증명 발급');
  await result(wallet, '발급했습니다');
  const issued = await wallet.getByLabel('자격증명 코드').inputValue();
  await type(cold, cold.getByLabel('자격증명 코드'), issued);
  await press(cold, '자격증명 저장');
  await result(cold, '저장했습니다');
  await a.bringToFront();
  await press(a, '요청 코드 만들기', { caption: '판매자의 성인 확인 요청도 코드로 옮깁니다.' });
  await result(a, '콜드월렛에 옮기세요');
  const ask = await a.getByLabel('요청 코드').inputValue();
  await type(cold, cold.getByLabel('요청 코드', { exact: true }), ask);
  await press(cold, '요청 확인', { caption: '콜드월렛이 누가 요청했는지 보여 주고, 사용자가 서명합니다.' });
  await cold.getByTestId('requester').waitFor();
  await press(cold, '승인하고 서명');
  await result(cold, '서명했습니다');
  const answer = await cold.getByLabel('응답 코드').inputValue();
  await a.bringToFront();
  await type(a, a.getByLabel('응답 코드'), answer);
  await press(a, '응답 코드 제출');
  await result(a, '콜드월렛 서명으로 성인 확인 완료', '한계: 물리적으로 분리된 장치는 아니며, 가짜 사이트가 요청 코드를 중계하는 공격에는 더 약합니다.', { extra: 2 });
  await coldContext.close();

  await card({
    title: '확인한 것과 남은 것',
    items: [
      '✔ 유출된 개인정보와 공개키만으로는 패스키 계정에 들어갈 수 없었습니다',
      '✔ 판매자는 생년월일도 배송지 내용도 모른 채 거래했습니다',
      '✔ 통신사와 계좌를 모두 뺏겨도, 주인이 대기 중에 취소하면 막혔습니다',
      '△ 계정 복구: 주인이 알아차리지 못하면 대기 뒤에 열립니다',
      '△ 영지식: 만료 시각이 단서이고, 기기에 묶이지 않습니다',
      '△ 열쇠 나누기: 접속 권한까지 새면 열립니다',
      '△ 콜드월렛: 물리적 분리가 아닙니다',
    ],
    note: '로컬 한 대에서 실행한 개념 검증입니다. 분산 운영, 실제 인증기, 독립 보안 감사는 확인하지 않았습니다.',
  }, 10);
}

// ---------------------------------------------------------------- run
try {
  let log = '';
  await new Promise((ready, reject) => {
    const collect = (chunk) => {
      log += chunk;
      if (log.includes('NQ-READY')) ready();
    };
    stack.stdout.on('data', collect);
    stack.stderr.on('data', collect);
    stack.on('exit', () => reject(new Error(`stack did not start:\n${log}`)));
  });
  const secrets = JSON.parse(readFileSync(join(data, 'secrets.json'), 'utf8'));
  browser = await chromium.launch({ channel: process.env.NQ_BROWSER ?? 'msedge' });
  composer = await browser.newPage({ viewport: { width: 1920, height: 1080 } });
  await composer.setContent(STAGE);
  await story(secrets);

  mkdirSync(outDir, { recursive: true });
  const list = frames.map((f) => `file '${f.file}'\nduration ${f.seconds.toFixed(3)}`).join('\n');
  // The concat reader ignores the last duration unless the file is named once more.
  writeFileSync(join(framesDir, 'list.txt'), `ffconcat version 1.0\n${list}\nfile '${frames.at(-1).file}'\n`);
  const encoded = spawnSync(ffmpeg, ['-y', '-loglevel', 'error', '-f', 'concat', '-i', join(framesDir, 'list.txt'),
    '-vf', 'fps=30,scale=in_range=full:out_range=tv,format=yuv420p', '-color_range', 'tv', '-c:v', 'libx264', '-preset', 'medium', '-crf', '21', '-movflags', '+faststart', output],
  { stdio: 'inherit' });
  if (encoded.status !== 0) throw new Error('ffmpeg failed');
  console.log(output);
} finally {
  await browser?.close();
  await stopStack();
  rmSync(data, { recursive: true, force: true, maxRetries: 5, retryDelay: 500 });
  if (!process.env.NQ_KEEP_FRAMES) rmSync(framesDir, { recursive: true, force: true });
  else console.log(`frames: ${framesDir}`);
}
