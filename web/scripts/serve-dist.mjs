#!/usr/bin/env node
import { createReadStream, existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { dirname, extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const WEB_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const APP_ROOT = resolve(WEB_ROOT, 'dist/web/browser');
const SITE_DATA_ROOT = resolve(
  process.env.SITE_DATA_DIR ?? resolve(WEB_ROOT, '../docs/contract/demo-site-data'),
);
const HOST = '127.0.0.1';
const SITE_DATA_PATH =
  /^\/site-data\/(?:[a-z][a-z-]{0,40}\.json|screenshots\/[A-Za-z0-9_-]{1,64}\.png)$/;
const PORT = Number(process.env.PORT ?? 4300);

const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.ttf': 'font/ttf',
  '.eot': 'application/vnd.ms-fontobject',
  '.txt': 'text/plain; charset=utf-8',
};

function contentSecurityPolicy() {
  const builtIndex = join(APP_ROOT, 'index.html');
  const indexPath = existsSync(builtIndex) ? builtIndex : resolve(WEB_ROOT, 'src/index.html');
  const indexHtml = readFileSync(indexPath, 'utf8');
  const match = indexHtml.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/);
  if (!match) {
    throw new Error('index.html has no Content-Security-Policy meta tag');
  }
  return `${match[1]}; frame-ancestors 'none'`;
}

const SECURITY_HEADERS = {
  'Content-Security-Policy': contentSecurityPolicy(),
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Cross-Origin-Resource-Policy': 'same-origin',
};

function resolveInside(root, urlPath) {
  let decoded;
  try {
    decoded = decodeURIComponent(urlPath);
  } catch {
    return null;
  }
  const candidate = normalize(join(root, decoded));
  return candidate === root || candidate.startsWith(root + sep) ? candidate : null;
}

function isFile(path) {
  return path !== null && existsSync(path) && statSync(path).isFile();
}

function send(response, status, path, extraHeaders = {}) {
  const headers = {
    ...SECURITY_HEADERS,
    ...extraHeaders,
    'Content-Type': CONTENT_TYPES[extname(path)] ?? 'application/octet-stream',
  };
  response.writeHead(status, headers);
  createReadStream(path).pipe(response);
}

function sendStatus(response, status, text) {
  response.writeHead(status, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
  response.end(text);
}

const server = createServer((request, response) => {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    sendStatus(response, 405, 'Method not allowed');
    return;
  }
  const url = new URL(request.url ?? '/', `http://${HOST}`);
  if (url.pathname.startsWith('/site-data/')) {
    const isAllowed = SITE_DATA_PATH.test(url.pathname);
    const path = isAllowed
      ? resolveInside(SITE_DATA_ROOT, url.pathname.slice('/site-data/'.length))
      : null;
    if (isFile(path)) {
      send(response, 200, path, { 'Cache-Control': 'no-cache' });
    } else {
      sendStatus(response, 404, 'Not found');
    }
    return;
  }
  const path = resolveInside(APP_ROOT, url.pathname);
  if (isFile(path)) {
    const isHashed = /-[A-Z0-9]{8}\.(js|css)$/.test(path) || path.includes(`${sep}media${sep}`);
    send(response, 200, path, {
      'Cache-Control': isHashed ? 'public, max-age=31536000, immutable' : 'no-cache',
    });
    return;
  }
  if (extname(url.pathname) !== '') {
    sendStatus(response, 404, 'Not found');
    return;
  }
  send(response, 200, join(APP_ROOT, 'index.html'), { 'Cache-Control': 'no-cache' });
});

server.listen(PORT, HOST, () => {
  console.log(`Serving ${APP_ROOT} at http://${HOST}:${PORT} (site data: ${SITE_DATA_ROOT})`);
});
