#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const WEB_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const BUILD_ROOT = resolve(
  process.env.PHISHING_RADAR_BUILD_DIR ?? join(WEB_ROOT, 'dist/web/browser'),
);
const COMMIT_PATTERN = /^[0-9a-f]{7,40}$/;
const SHORT_COMMIT_LENGTH = 7;
const BUILD_ID_META = /<meta\s+name="phishing-radar-build-id"\s+content="([^"]*)"\s*\/?>/g;
const BUILT_AT_META = /<meta\s+name="phishing-radar-built-at"\s+content="([^"]*)"\s*\/?>/g;

/** The commit's first seven hex characters, null when unset, or throws when it is not a commit. */
export function parseBuildId(raw) {
  const value = (raw ?? '').trim().toLowerCase();
  if (value === '') {
    return null;
  }
  if (!COMMIT_PATTERN.test(value)) {
    throw new Error('WORKERS_CI_COMMIT_SHA must be a commit hash of 7 to 40 hex characters');
  }
  return value.slice(0, SHORT_COMMIT_LENGTH);
}

/** The time as the site reads it: ISO, in UTC, to the second. */
export function formatBuiltAt(time) {
  return time.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** The build's index.html with its build id (or an empty one) and build time filled in. */
export function stampIndexHtml(indexHtml, buildId, builtAt) {
  const buildIdMatches = [...indexHtml.matchAll(BUILD_ID_META)];
  const builtAtMatches = [...indexHtml.matchAll(BUILT_AT_META)];
  if (buildIdMatches.length !== 1 || builtAtMatches.length !== 1) {
    throw new Error(
      'index.html must hold one phishing-radar-build-id and one built-at meta element',
    );
  }
  if (buildIdMatches[0][1] !== '' || builtAtMatches[0][1] !== '') {
    throw new Error('index.html is already stamped: run ng build again first');
  }
  return indexHtml
    .replace(BUILD_ID_META, `<meta name="phishing-radar-build-id" content="${buildId ?? ''}" />`)
    .replace(BUILT_AT_META, `<meta name="phishing-radar-built-at" content="${builtAt}" />`);
}

function selfTest() {
  if (parseBuildId('4E9FAE7c0ffee0123456789abcdef0123456789a') !== '4e9fae7') {
    throw new Error('self-test: a full commit hash did not shorten to its first seven characters');
  }
  if (parseBuildId(' ') !== null) {
    throw new Error('self-test: an empty commit was not read as unknown');
  }
  for (const value of ['4e9fae', 'main', '4e9fae7"', '<script>', '4e9fae7 x']) {
    let isRefused = false;
    try {
      parseBuildId(value);
    } catch {
      isRefused = true;
    }
    if (!isRefused) {
      throw new Error(`self-test: accepted ${JSON.stringify(value)} as a commit`);
    }
  }
  if (formatBuiltAt(new Date(Date.UTC(2026, 11, 13, 18, 4, 5, 678))) !== '2026-12-13T18:04:05Z') {
    throw new Error('self-test: the build time is not ISO to the second');
  }
}

function main() {
  selfTest();
  const buildId = parseBuildId(process.env.WORKERS_CI_COMMIT_SHA);
  const builtAt = formatBuiltAt(new Date());
  const indexPath = join(BUILD_ROOT, 'index.html');
  if (!existsSync(indexPath)) {
    throw new Error(`no build at ${BUILD_ROOT}: run ng build first`);
  }
  writeFileSync(indexPath, stampIndexHtml(readFileSync(indexPath, 'utf8'), buildId, builtAt));
  console.log(`Build in ${BUILD_ROOT} stamped: ${buildId ?? 'no commit'}, built ${builtAt}`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (error) {
    console.error(`stamp-build: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}
