#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const WEB_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BUILD_ROOT = resolve(
  process.env.PHISHING_RADAR_BUILD_DIR ?? join(WEB_ROOT, 'dist/web/browser'),
);
const DEFAULT_DATA_URL = '/site-data/';
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost']);
const CONTACT_PATTERN = /^[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}$/;
const DATA_URL_META = /<meta\s+name="phishing-radar-data-url"\s+content="([^"]*)"\s*\/?>/g;
const CSP_META = /(<meta\s+http-equiv="Content-Security-Policy"\s+content=")([^"]+)("\s*\/?>)/g;
const DATA_DIRECTIVES = ['connect-src', 'img-src'];

/** The bucket's address as the site will fetch it, or throws. */
export function parseDataUrl(raw) {
  const value = (raw ?? '').trim();
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error(
      'PHISHING_RADAR_DATA_URL must be an absolute https address, such as https://data.example.org/',
    );
  }
  const isAllowedScheme =
    url.protocol === 'https:' || (url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname));
  if (!isAllowedScheme) {
    throw new Error(
      'PHISHING_RADAR_DATA_URL must use https (plain http only on 127.0.0.1 or localhost)',
    );
  }
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') {
    throw new Error('PHISHING_RADAR_DATA_URL must not carry a user, password, query or fragment');
  }
  if (!url.pathname.endsWith('/')) {
    throw new Error('PHISHING_RADAR_DATA_URL must end in "/"');
  }
  if (value !== url.href) {
    throw new Error(`PHISHING_RADAR_DATA_URL must be written as ${url.href}`);
  }
  return url.href;
}

/** The corrections address, null when unset, or throws when it is not one plain email address. */
export function parseContact(raw) {
  const value = (raw ?? '').trim();
  if (value === '') {
    return null;
  }
  if (!CONTACT_PATTERN.test(value)) {
    throw new Error(
      'PHISHING_RADAR_CONTACT must be one plain email address, such as corrections@example.org',
    );
  }
  return value;
}

/** The policy with the data origin added to connect-src and img-src. */
export function widenPolicy(policy, origin) {
  const directives = policy
    .split(';')
    .map((part) => part.trim())
    .filter((part) => part !== '');
  for (const name of DATA_DIRECTIVES) {
    const index = directives.findIndex((part) => part.split(/\s+/)[0] === name);
    if (index === -1) {
      throw new Error(`the build's Content-Security-Policy has no ${name}`);
    }
    if (directives[index] !== `${name} 'self'`) {
      throw new Error(
        `expected "${name} 'self'" in the build's policy, found "${directives[index]}"`,
      );
    }
    directives[index] = `${name} 'self' ${origin}`;
  }
  return directives.join('; ');
}

/** The build's index.html for the public site: the data address, its contact and its policy. */
export function configureIndexHtml(indexHtml, dataUrl, contact) {
  const dataUrlMatches = [...indexHtml.matchAll(DATA_URL_META)];
  if (dataUrlMatches.length !== 1) {
    throw new Error('index.html must hold one phishing-radar-data-url meta element');
  }
  if (
    dataUrlMatches[0][1] !== DEFAULT_DATA_URL ||
    indexHtml.includes('name="phishing-radar-contact"')
  ) {
    throw new Error('index.html is already configured: run ng build again first');
  }
  const cspMatches = [...indexHtml.matchAll(CSP_META)];
  if (cspMatches.length !== 1) {
    throw new Error('index.html must hold one Content-Security-Policy meta element');
  }
  const policy = widenPolicy(cspMatches[0][2], new URL(dataUrl).origin);
  const contactMeta =
    contact === null ? '' : `\n    <meta name="phishing-radar-contact" content="${contact}" />`;
  const configured = indexHtml
    .replace(
      DATA_URL_META,
      `<meta name="phishing-radar-data-url" content="${dataUrl}" />${contactMeta}`,
    )
    .replace(CSP_META, (_match, start, _policy, end) => `${start}${policy}${end}`);
  return { html: configured, policy };
}

/**
 * Cloudflare Pages' _headers: the LAN's nginx headers on every response, and long caching for
 * fonts.
 */
export function buildHeadersFile(policy) {
  const headerLines = [
    `Content-Security-Policy: ${policy}; frame-ancestors 'none'`,
    'X-Content-Type-Options: nosniff',
    'X-Frame-Options: DENY',
    'Referrer-Policy: no-referrer',
    'Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    'Cross-Origin-Opener-Policy: same-origin',
    'Cross-Origin-Resource-Policy: same-origin',
    'X-Robots-Tag: noindex, nofollow',
  ];
  for (const line of headerLines) {
    if (line.length > 1990) {
      throw new Error('a _headers line would pass Cloudflare Pages’ 2,000-character limit');
    }
  }
  return [
    '/*',
    ...headerLines.map((line) => `  ${line}`),
    '',
    '/media/*',
    '  Cache-Control: public, max-age=31536000, immutable',
    '',
  ].join('\n');
}

function selfTest() {
  const mustPass = [
    'https://data.example.org/',
    'https://data.example.org/radar/',
    'http://127.0.0.1:4302/',
  ];
  const mustFail = [
    '',
    '/site-data/',
    'http://data.example.org/',
    'https://data.example.org',
    'https://DATA.example.org/',
    'https://user@data.example.org/',
    'https://data.example.org/?x=1',
    'https://data.example.org/#x',
    'javascript:alert(1)//',
  ];
  for (const value of mustPass) {
    parseDataUrl(value);
  }
  for (const value of mustFail) {
    let isRefused = false;
    try {
      parseDataUrl(value);
    } catch {
      isRefused = true;
    }
    if (!isRefused) {
      throw new Error(`self-test: accepted ${JSON.stringify(value)} as a data address`);
    }
  }
  for (const value of ['a@example', 'mailto:a@example.org', '<a@example.org>', 'a"b@example.org']) {
    let isRefused = false;
    try {
      parseContact(value);
    } catch {
      isRefused = true;
    }
    if (!isRefused) {
      throw new Error(`self-test: accepted ${JSON.stringify(value)} as a contact`);
    }
  }
}

function main() {
  selfTest();
  const dataUrl = parseDataUrl(process.env.PHISHING_RADAR_DATA_URL);
  const contact = parseContact(process.env.PHISHING_RADAR_CONTACT);
  const indexPath = join(BUILD_ROOT, 'index.html');
  if (!existsSync(indexPath)) {
    throw new Error(`no build at ${BUILD_ROOT}: run ng build first`);
  }
  const { html, policy } = configureIndexHtml(readFileSync(indexPath, 'utf8'), dataUrl, contact);
  const headers = buildHeadersFile(policy);
  writeFileSync(indexPath, html);
  writeFileSync(join(BUILD_ROOT, '_headers'), headers);
  console.log(
    `Public site in ${BUILD_ROOT}: data from ${dataUrl}${contact === null ? '' : `, contact ${contact}`}`,
  );
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (error) {
    console.error(
      `configure-public-site: ${error instanceof Error ? error.message : String(error)}`,
    );
    process.exit(1);
  }
}
