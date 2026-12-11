// Starts the Java services, the Node proof sidecars and the local front door. Everything listens on loopback only.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, openSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startEdge } from './edge.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const data = resolve(process.env.NQ_DEMO_DATA ?? join(root, '.data'));
const dist = join(root, 'web', 'dist');

function fail(message) {
  console.error(message);
  process.exit(1);
}

function jar(module) {
  const dir = join(root, 'server', module, 'build', 'libs');
  const name = existsSync(dir) && readdirSync(dir).find((f) => f.endsWith('.jar') && !f.endsWith('-plain.jar'));
  if (!name) fail(`${module} 빌드가 없습니다. 먼저 실행: ./gradlew bootJar`);
  return join(dir, name);
}

const free = (port) => new Promise((done) => {
  const probe = createServer();
  probe.once('error', () => done(false));
  probe.listen(port, '127.0.0.1', () => probe.close(() => done(true)));
});

const SECRET_NAMES = ['shopAKey', 'shopBKey', 'issuerOperatorToken', 'carrierOperatorToken',
  'telecomOwnerCode', 'bankOwnerCode', 'telecomOperatorToken', 'bankOperatorToken', 'zkSignerToken', 'custodianCarrierKey'];

function secrets() {
  const file = join(data, 'secrets.json');
  const current = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {};
  const missing = SECRET_NAMES.filter((name) => !current[name]);
  if (!missing.length) return current;
  for (const name of missing) current[name] = randomBytes(24).toString('base64url');
  writeFileSync(file, JSON.stringify(current, null, 2), { mode: 0o600 });
  return current;
}

if (!existsSync(join(dist, 'shop', 'index.html'))) fail('web 빌드가 없습니다. 먼저 실행: npm --prefix web run build');
if (!existsSync(join(root, 'zk', 'node_modules'))) fail('zk 의존성이 없습니다. 먼저 실행: npm --prefix zk ci');
for (const port of [8081, 8082, 8083, 8084, 8085, 8086, 8087, 8088, 8089, 8090, 5201, 5202, 5203, 5204, 5205, 5206, 5207, 5208]) {
  if (!(await free(port))) fail(`포트 ${port} 이(가) 이미 사용 중입니다.`);
}
mkdirSync(join(data, 'logs'), { recursive: true });
const s = secrets();

// Each service receives only its own secrets and data directory.
// A real deployment would wait about a day before a recovered passkey works; the demo waits one minute.
const recoveryDelay = process.env.NQ_RECOVERY_DELAY ?? 'PT60S';
// A real deployment would let zero-knowledge credentials live about a day; the demo uses one to two minutes.
const zkSlot = process.env.NQ_ZK_SLOT_SECONDS ?? '60';
const zk = (name, role, port, env = {}) => ({ name, script: join(root, 'zk', 'server.mjs'), port,
  env: { NQ_ZK_ROLE: role, NQ_PORT: String(port), ...env } });
const provider = (name, port, publicPort, ownerCode, operatorToken) => ({ name, module: 'provider', port,
  env: { NQ_PROVIDER_ID: name, NQ_PORT: String(port), NQ_PUBLIC_ORIGIN: `http://${name}.localhost:${publicPort}`,
    NQ_OWNER_CODE: ownerCode, NQ_PROVIDER_OPERATOR_TOKEN: operatorToken, NQ_LAB_ENABLED: 'true' } });
const services = [
  provider('telecom', 8085, 5206, s.telecomOwnerCode, s.telecomOperatorToken),
  provider('bank', 8086, 5207, s.bankOwnerCode, s.bankOperatorToken),
  zk('zk-signer', 'signer', 8087, { NQ_ZK_SIGNER_TOKEN: s.zkSignerToken }),
  zk('zk-shop-a', 'verifier', 8088),
  zk('zk-shop-b', 'verifier', 8089),
  { name: 'issuer', module: 'issuer', port: 8083, env: { NQ_ISSUER_OPERATOR_TOKEN: s.issuerOperatorToken,
    NQ_ZK_SIGNER_TOKEN: s.zkSignerToken, NQ_ZK_SLOT_SECONDS: zkSlot, NQ_LAB_ENABLED: 'true' } },
  { name: 'carrier', module: 'carrier', port: 8084,
    env: { NQ_CARRIER_OPERATOR_TOKEN: s.carrierOperatorToken, NQ_SHOP_A_KEY: s.shopAKey, NQ_SHOP_B_KEY: s.shopBKey,
      NQ_CUSTODIAN_CARRIER_KEY: s.custodianCarrierKey, NQ_LAB_ENABLED: 'true' } },
  { name: 'custodian', module: 'custodian', port: 8090, env: { NQ_CUSTODIAN_CARRIER_KEY: s.custodianCarrierKey } },
  { name: 'shop-a', module: 'shop', port: 8081,
    env: { NQ_SHOP_ID: 'shop-a', NQ_PORT: '8081', NQ_PUBLIC_ORIGIN: 'http://shop-a.localhost:5201', NQ_SHOP_KEY: s.shopAKey, NQ_LAB_ENABLED: 'true', NQ_RECOVERY_DELAY: recoveryDelay } },
  { name: 'shop-b', module: 'shop', port: 8082,
    env: { NQ_SHOP_ID: 'shop-b', NQ_PORT: '8082', NQ_PUBLIC_ORIGIN: 'http://shop-b.localhost:5202', NQ_SHOP_KEY: s.shopBKey, NQ_LAB_ENABLED: 'true', NQ_ZK_VERIFIER_URL: 'http://127.0.0.1:8089', NQ_RECOVERY_DELAY: recoveryDelay } },
];

const java = process.env.JAVA_HOME ? join(process.env.JAVA_HOME, 'bin', 'java') : 'java';
const inherited = Object.fromEntries(Object.entries(process.env)
  .filter(([key]) => /^(path|systemroot|temp|tmp|home|userprofile|lang)$/i.test(key)));
const children = [];
let stopEdge = () => {};
let stopping = false;

function stop(code = 0) {
  if (stopping) return;
  stopping = true;
  stopEdge();
  children.forEach((child) => child.kill());
  process.exitCode = code;
}
process.on('SIGINT', () => stop());
process.on('SIGTERM', () => stop());
process.on('exit', () => children.forEach((child) => child.kill()));
// The test runner closes this pipe when it is done.
if (process.env.NQ_STOP_ON_STDIN_END) process.stdin.on('end', () => stop()).resume();

for (const service of services) {
  const log = openSync(join(data, 'logs', `${service.name}.log`), 'w');
  const [command, args] = service.script ? [process.execPath, [service.script]]
    : [java, ['-Xmx256m', '-Dfile.encoding=UTF-8', '-jar', jar(service.module)]];
  const child = spawn(command, args, {
    env: { ...inherited, ...service.env, NQ_DATA_DIR: join(data, service.name).replaceAll('\\', '/') },
    stdio: ['ignore', log, log],
    windowsHide: true,
  });
  child.on('error', () => fail(`${service.name} 를 실행할 수 없습니다. Java 서비스라면 JAVA_HOME(JDK 21)을 확인하세요.`));
  child.on('exit', (code) => {
    if (stopping) return;
    console.error(`${service.name} 종료(code ${code}). 로그: ${join(data, 'logs', `${service.name}.log`)}`);
    stop(1);
  });
  children.push(child);
}

const ready = async (port) => {
  for (let i = 0; i < 120 && !stopping; i++) {
    try {
      await fetch(`http://127.0.0.1:${port}/`);
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  fail(`포트 ${port} 서비스가 뜨지 않았습니다. ${join(data, 'logs')} 를 확인하세요.`);
};
await Promise.all(services.map((service) => ready(service.port)));
if (!stopping) {
  stopEdge = await startEdge(dist);
  console.log(`
NULVERIQ 데모가 실행 중입니다. (종료: Ctrl+C)
  지갑        http://wallet.localhost:5203
  판매자 A    http://shop-a.localhost:5201
  판매자 B    http://shop-b.localhost:5202
  배송업체    http://carrier.localhost:5204
  공격자 실험 http://lab.localhost:5205
  가짜 통신사 http://telecom.localhost:5206
  가짜 은행   http://bank.localhost:5207
  콜드월렛    http://cold.localhost:5208
담당자 토큰과 본인 확인 코드는 ${join(data, 'secrets.json')} 에 있습니다.
NQ-READY`);
}
