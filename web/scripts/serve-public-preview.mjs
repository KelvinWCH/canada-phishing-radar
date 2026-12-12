#!/usr/bin/env node
import {
  cpSync,
  createReadStream,
  existsSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createServer } from 'node:http';
import { dirname, extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildHeadersFile, configureIndexHtml } from './configure-public-site.mjs';

const WEB_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BUILD_ROOT = resolve(WEB_ROOT, 'dist/web/browser');
const PREVIEW_ROOT = resolve(WEB_ROOT, 'dist/web/public-preview');
const DATA_ROOTS = [
  resolve(WEB_ROOT, '../docs/contract/demo-site-data-public'),
  resolve(WEB_ROOT, '../docs/contract/demo-site-data'),
];
const HOST = '127.0.0.1';
const SITE_PORT = Number(process.env.SITE_PORT ?? 4301);
const DATA_PORT = Number(process.env.DATA_PORT ?? 4302);
const SITE_ORIGIN = `http://${HOST}:${SITE_PORT.toString()}`;
const DATA_URL = `http://${HOST}:${DATA_PORT.toString()}/`;
const PREVIEW_CONTACT = 'corrections@example.org';
const DATA_KEY = /^\/(?:[a-z][a-z-]{0,40}\.json|screenshots\/[a-f0-9]{1,64}\.(?:webp|png))$/;

const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.ttf': 'font/ttf',
  '.txt': 'text/plain; charset=utf-8',
};

function preparePreview() {
  if (!existsSync(join(BUILD_ROOT, 'index.html'))) {
    throw new Error(`no build at ${BUILD_ROOT}: run ng build first`);
  }
  rmSync(PREVIEW_ROOT, { recursive: true, force: true });
  cpSync(BUILD_ROOT, PREVIEW_ROOT, { recursive: true });
  const indexPath = join(PREVIEW_ROOT, 'index.html');
  const { html, policy } = configureIndexHtml(
    readFileSync(indexPath, 'utf8'),
    DATA_URL,
    PREVIEW_CONTACT,
  );
  writeFileSync(indexPath, html);
  writeFileSync(join(PREVIEW_ROOT, '_headers'), buildHeadersFile(policy));
}

function parseHeadersFile(text) {
  const rules = [];
  for (const line of text.split('\n')) {
    if (line.trim() === '' || line.trim().startsWith('#')) {
      continue;
    }
    if (!/^\s/.test(line)) {
      rules.push({ pattern: line.trim(), headers: [] });
      continue;
    }
    const separator = line.indexOf(':');
    const rule = rules.at(-1);
    if (rule === undefined || separator === -1) {
      throw new Error(`_headers: cannot read ${JSON.stringify(line)}`);
    }
    rule.headers.push([line.slice(0, separator).trim(), line.slice(separator + 1).trim()]);
  }
  return rules;
}

function headersFor(rules, urlPath) {
  const headers = {};
  for (const rule of rules) {
    const isMatch = rule.pattern.endsWith('*')
      ? urlPath.startsWith(rule.pattern.slice(0, -1))
      : urlPath === rule.pattern;
    if (!isMatch) {
      continue;
    }
    for (const [name, value] of rule.headers) {
      headers[name] = name in headers ? `${headers[name]}, ${value}` : value;
    }
  }
  return headers;
}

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

function send(response, request, status, path, headers) {
  response.writeHead(status, {
    ...headers,
    'Content-Type': CONTENT_TYPES[extname(path)] ?? 'application/octet-stream',
  });
  if (request.method === 'HEAD') {
    response.end();
    return;
  }
  createReadStream(path).pipe(response);
}

function sendStatus(response, status, text, headers = {}) {
  response.writeHead(status, { ...headers, 'Content-Type': 'text/plain; charset=utf-8' });
  response.end(text);
}

function startSite(rules) {
  const server = createServer((request, response) => {
    const url = new URL(request.url ?? '/', SITE_ORIGIN);
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      sendStatus(response, 405, 'Method not allowed', headersFor(rules, url.pathname));
      return;
    }
    const path = resolveInside(PREVIEW_ROOT, url.pathname);
    if (isFile(path) && url.pathname !== '/_headers') {
      send(response, request, 200, path, headersFor(rules, url.pathname));
      return;
    }
    send(response, request, 200, join(PREVIEW_ROOT, 'index.html'), headersFor(rules, url.pathname));
  });
  server.listen(SITE_PORT, HOST);
}

function bucketHeaders(request) {
  const headers = { Vary: 'Origin' };
  if (request.headers.origin === SITE_ORIGIN) {
    headers['Access-Control-Allow-Origin'] = SITE_ORIGIN;
  }
  return headers;
}

function cacheControlFor(urlPath) {
  if (urlPath === '/live.json') {
    return 'public, max-age=10';
  }
  return urlPath.startsWith('/screenshots/')
    ? 'public, max-age=31536000, immutable'
    : 'public, max-age=60';
}

function startData() {
  const server = createServer((request, response) => {
    const url = new URL(request.url ?? '/', DATA_URL);
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      sendStatus(response, 403, 'Forbidden', { Vary: 'Origin' });
      return;
    }
    const path = DATA_KEY.test(url.pathname)
      ? DATA_ROOTS.map((root) => resolveInside(root, url.pathname.slice(1))).find(isFile)
      : undefined;
    if (path === undefined) {
      sendStatus(response, 404, 'NoSuchKey', bucketHeaders(request));
      return;
    }
    send(response, request, 200, path, {
      ...bucketHeaders(request),
      'Cache-Control': cacheControlFor(url.pathname),
    });
  });
  server.listen(DATA_PORT, HOST);
}

preparePreview();
startSite(parseHeadersFile(readFileSync(join(PREVIEW_ROOT, '_headers'), 'utf8')));
startData();
console.log(`Public preview at ${SITE_ORIGIN}, data at ${DATA_URL}`);
