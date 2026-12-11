// Local front door: one origin per participant, static files plus an explicit allowlist of proxied API routes.
import { createHash } from 'node:crypto';
import { createServer, request as httpRequest } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, basename } from 'node:path';

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css' };
const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
};

// The cold wallet is one file with its script and style inside. The policy allows exactly those bytes and no
// URL, so neither script nor markup on that page can ask any server for anything. (Leaving the page and WebRTC
// are outside what this header controls.)
function sealed(html) {
  const hashes = (tag) => [...html.matchAll(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)</${tag}>`, 'g'))]
    .map((match) => `'sha256-${createHash('sha256').update(match[1]).digest('base64')}'`).join(' ');
  // A hash also lets through an external script that carries it as "integrity", whatever its URL, and the request
  // leaves before the content is compared. The second policy names no URL and no hash, so it refuses every
  // load from an address; a browser applies both.
  return {
    ...SECURITY_HEADERS,
    'Content-Security-Policy': [`default-src 'none'; script-src ${hashes('script')}; style-src ${hashes('style')}; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`,
    "script-src 'unsafe-inline'; style-src 'unsafe-inline'"],
  };
}

const SHOP_ORIGINS = { 'shop-a': 'http://shop-a.localhost:5201', 'shop-b': 'http://shop-b.localhost:5202' };
const SHOP_PORTS = { 'shop-a': 8081, 'shop-b': 8082 };

// Exact allowlists: the lab-only endpoints are not reachable through a shop's own origin.
const only = (port, pattern) => (method, path) => (pattern.test(path) ? { port, path } : null);
const SHOP_API = /^\/api\/(me|logout|(register|login)\/(options|verify)|age\/(request|verify|verify-zk)|passkeys(\/(options|verify|remove))?|recovery(\/(abort|cancel|nonce|options|finish|enroll(\/nonce)?))?|orders(\/[\w-]+\/(delivery|cancel|return))?)$/;
const CARRIER_API = /^\/api\/operator\/shipments(\/[\w-]+\/(reveal|delivered|returned))?$/;

const PROVIDER_API = /^\/api\/attest$/; // keys are fetched server to server; lab endpoints stay off this origin
const PROVIDERS = { telecom: { port: 8085, origin: 'http://telecom.localhost:5206' }, bank: { port: 8086, origin: 'http://bank.localhost:5207' } };

const walletRoutes = (method, path) => {
  if (method === 'GET' && path === '/issuer-api/personas') return { port: 8083, path: '/api/personas' };
  if (method === 'POST' && path === '/issuer-api/issue') return { port: 8083, path: '/api/issue' };
  if (method === 'POST' && path === '/issuer-api/zk/issue') return { port: 8083, path: '/api/zk/issue' };
  if (method === 'GET' && path === '/carrier-api/public-key') return { port: 8084, path: '/api/public-key' };
  if (method === 'GET' && path === '/custodian-api/public-key') return { port: 8090, path: '/api/public-key' };
  return null;
};

// The lab plays an attacker with their own server, so the Origin it presents upstream is forged on purpose.
const labRoutes = (method, path) => {
  const shop = path.match(/^\/(shop-a|shop-b)(\/api\/(?:lab\/dump|legacy\/recover|login\/options|login\/verify))$/);
  if (shop) return { port: SHOP_PORTS[shop[1]], path: shop[2], origin: SHOP_ORIGINS[shop[1]] };
  const provider = path.match(/^\/(telecom|bank)-api\/(hijack|open-account)$/);
  if (method === 'POST' && provider) {
    const { port, origin } = PROVIDERS[provider[1]];
    return { port, path: `/api/${provider[2]}`, origin };
  }
  if (method === 'POST' && path === '/issuer-api/revoke') return { port: 8083, path: '/api/revoke', origin: 'http://wallet.localhost:5203' };
  if (method === 'GET' && path === '/carrier-api/operator/shipments') return { port: 8084, path: '/api/operator/shipments' };
  if (method === 'GET' && path === '/issuer-api/lab/records') return { port: 8083, path: '/api/lab/records' };
  if (method === 'GET' && path === '/carrier-api/lab/steal') return { port: 8084, path: '/api/lab/steal' };
  if (method === 'POST' && path === '/custodian-api/release') return { port: 8090, path: '/api/release', origin: 'http://custodian.localhost' };
  return null;
};

const SITES = [
  { host: 'shop-a.localhost', port: 5201, app: 'shop', route: only(8081, SHOP_API) },
  { host: 'shop-b.localhost', port: 5202, app: 'shop', route: only(8082, SHOP_API) },
  { host: 'wallet.localhost', port: 5203, app: 'wallet', route: walletRoutes },
  { host: 'carrier.localhost', port: 5204, app: 'carrier', route: only(8084, CARRIER_API) },
  { host: 'lab.localhost', port: 5205, app: 'lab', route: labRoutes },
  { host: 'telecom.localhost', port: 5206, app: 'provider', route: only(8085, PROVIDER_API) },
  { host: 'bank.localhost', port: 5207, app: 'provider', route: only(8086, PROVIDER_API) },
  { host: 'cold.localhost', port: 5208, app: 'cold', route: () => null, selfContained: true },
];

function proxy(req, res, target, query) {
  const headers = { ...req.headers, host: `127.0.0.1:${target.port}` };
  if (target.origin && headers.origin) headers.origin = target.origin;
  const upstream = httpRequest(
    { host: '127.0.0.1', port: target.port, method: req.method, path: target.path + query, headers },
    (answer) => {
      res.writeHead(answer.statusCode, { ...answer.headers, ...SECURITY_HEADERS });
      answer.pipe(res);
    });
  upstream.on('error', () => {
    if (!res.headersSent) res.writeHead(502);
    res.end();
  });
  req.pipe(upstream);
}

function handler(site, dist) {
  const origin = `http://${site.host}:${site.port}`;
  return async (req, res) => {
    const fail = (status) => { res.writeHead(status, SECURITY_HEADERS); res.end(); };
    if (req.headers.host !== `${site.host}:${site.port}`) return fail(421);
    const safe = req.method === 'GET' || req.method === 'HEAD';
    if (!safe && req.headers.origin && req.headers.origin !== origin) return fail(403);
    let url;
    try {
      url = new URL(req.url, origin);
    } catch {
      return fail(400);
    }
    const target = site.route(req.method, url.pathname);
    if (target) return proxy(req, res, target, url.search);
    if (!safe) return fail(404);
    const file = url.pathname === '/' ? join(dist, site.app, 'index.html')
      : url.pathname.startsWith('/assets/') && !site.selfContained ? join(dist, 'assets', basename(url.pathname)) : null;
    if (!file) return fail(404);
    try {
      const body = await readFile(file);
      // Browsers hash inline text with LF line ends, so the same is served and hashed.
      const page = site.selfContained ? body.toString('utf8').replace(/\r\n?/g, '\n') : null;
      res.writeHead(200, { 'Content-Type': TYPES[extname(file)] ?? 'application/octet-stream', ...(page ? sealed(page) : SECURITY_HEADERS) });
      res.end(page ?? body);
    } catch {
      fail(404);
    }
  };
}

/** Listens on both loopback addresses because browsers may resolve *.localhost to either. */
export async function startEdge(dist) {
  const servers = [];
  for (const site of SITES) {
    for (const address of ['127.0.0.1', '::1']) {
      const server = createServer(handler(site, dist));
      await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(site.port, address, resolve);
      });
      servers.push(server);
    }
  }
  return () => servers.forEach((s) => { s.closeAllConnections(); s.close(); });
}
