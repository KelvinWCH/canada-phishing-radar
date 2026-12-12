import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const WEB_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const APP_ROOT = join(WEB_ROOT, 'src', 'app');

const PAGES = {
  about: { specs: ['public-site.spec.ts'], routes: ['about'] },
  candidates: {
    specs: [
      'candidate-page.spec.ts',
      'assessment.spec.ts',
      'combined-score.spec.ts',
      'model-shape-notice.spec.ts',
    ],
    routes: [
      'candidate-detail',
      'candidate-probably-legitimate',
      'candidate-mixed-reasons',
      'candidate-no-reasons',
    ],
  },
  'how-it-works': {
    specs: ['how-it-works.spec.ts', 'model-missing.spec.ts', 'live.spec.ts'],
    routes: ['how-it-works'],
  },
  model: {
    specs: ['model.spec.ts', 'combined-score.spec.ts', 'model-missing.spec.ts'],
    routes: ['model'],
  },
  network: { specs: ['graph.spec.ts', 'live-map.spec.ts', 'live.spec.ts'], routes: ['network'] },
  'not-found': { specs: [], routes: [] },
};

const ALWAYS_SPECS = ['routes.spec.ts', 'safety.spec.ts'];
const PER_ROUTE_SPECS = ['accessibility.spec.ts', 'screenshots.spec.ts'];
const SITE_WIDE_PAGE_COUNT = 4;

const MAJOR = [
  /^web\/package(-lock)?\.json$/,
  /^web\/angular\.json$/,
  /^web\/tsconfig[^/]*\.json$/,
  /^web\/playwright\.config\.ts$/,
  /^web\/scripts\/(serve-dist|serve-public-preview|stamp-build|configure-public-site)\.mjs$/,
  /^web\/scripts\/run-in-(node|playwright)\.sh$/,
  /^docs\/contract\//,
];
const NO_TESTS = [
  /^web\/scripts\/(check-[^/]+|generate-contract|affected)\.mjs$/,
  /^web\/scripts\/run-affected\.sh$/,
  /^web\/[^/]+\.md$/,
  /^web\/(eslint\.config\.[cm]?js|\.prettier[^/]*|\.gitignore|\.editorconfig)$/,
];
const SITE_WIDE = [
  /^web\/src\/(styles\.scss|index\.html|main\.ts)$/,
  /^web\/src\/app\/app\.[^/]+$/,
  /^web\/public\//,
  /^web\/e2e\/(?![^/]+\.spec\.ts$)[^/]+\.ts$/,
];

function listFiles(folder, predicate) {
  const found = [];
  for (const name of readdirSync(folder)) {
    const path = join(folder, name);
    if (statSync(path).isDirectory()) {
      found.push(...listFiles(path, predicate));
    } else if (predicate(path)) {
      found.push(path);
    }
  }
  return found;
}

function buildImporters() {
  const importers = new Map();
  const sources = listFiles(APP_ROOT, (path) => path.endsWith('.ts') && !path.endsWith('.spec.ts'));
  const pattern = /(?:from\s+|import\s*\()\s*['"](\.{1,2}\/[^'"]+)['"]/g;
  for (const file of sources) {
    const text = readFileSync(file, 'utf8');
    for (const match of text.matchAll(pattern)) {
      const base = resolve(dirname(file), match[1]);
      const target = [`${base}.ts`, join(base, 'index.ts')].find((candidate) =>
        existsSync(candidate),
      );
      if (target !== undefined) {
        if (!importers.has(target)) importers.set(target, new Set());
        importers.get(target).add(file);
      }
    }
  }
  return importers;
}

function ownersOf(file) {
  if (file.endsWith('.ts')) return [file];
  const folder = dirname(file);
  const name = file.slice(folder.length + 1);
  if (!existsSync(folder)) return [];
  return readdirSync(folder)
    .filter((each) => each.endsWith('.ts') && !each.endsWith('.spec.ts'))
    .map((each) => join(folder, each))
    .filter((each) => readFileSync(each, 'utf8').includes(name));
}

function pageOf(file) {
  const parts = relative(APP_ROOT, file).split(/[\\/]/);
  return parts.length > 1 && parts[0] in PAGES ? parts[0] : undefined;
}

function isShell(file) {
  return dirname(file) === APP_ROOT;
}

function usersOf(file, importers) {
  const pages = new Set();
  let isShellUser = false;
  const seen = new Set();
  const queue = ownersOf(file);
  while (queue.length > 0) {
    const current = queue.shift();
    if (seen.has(current)) continue;
    seen.add(current);
    const page = pageOf(current);
    if (page !== undefined) {
      pages.add(page);
      continue;
    }
    if (isShell(current)) {
      isShellUser = true;
      continue;
    }
    queue.push(...(importers.get(current) ?? []));
  }
  return { pages, isShellUser };
}

function plan(changed, forceAll) {
  const web = changed.filter(
    (path) => path.startsWith('web/') || path.startsWith('docs/contract/'),
  );
  const result = {
    scope: 'none',
    reasons: [],
    pages: new Set(),
    unitIncludes: new Set(),
    changedSpecs: new Set(),
  };
  if (forceAll) {
    result.scope = 'all';
    result.reasons.push('--all');
    return result;
  }
  let importers;
  for (const path of web) {
    if (MAJOR.some((rule) => rule.test(path))) {
      result.scope = 'all';
      result.reasons.push(`${path} (a major change)`);
      continue;
    }
    if (NO_TESTS.some((rule) => rule.test(path))) continue;
    if (SITE_WIDE.some((rule) => rule.test(path))) {
      if (result.scope !== 'all') result.scope = 'site';
      result.reasons.push(`${path} (site-wide)`);
      continue;
    }
    const specMatch = /^web\/e2e\/([^/]+\.spec\.ts)$/.exec(path);
    if (specMatch) {
      if (existsSync(join(WEB_ROOT, 'e2e', specMatch[1]))) result.changedSpecs.add(specMatch[1]);
      if (result.scope === 'none') result.scope = 'pages';
      continue;
    }
    if (!path.startsWith('web/src/app/')) continue;
    const file = join(WEB_ROOT, path.slice('web/'.length));
    if (path.endsWith('.spec.ts')) {
      if (existsSync(file)) result.unitIncludes.add(path.slice('web/'.length));
      if (result.scope === 'none') result.scope = 'pages';
      continue;
    }
    const page = pageOf(file);
    if (page !== undefined) {
      result.pages.add(page);
      if (result.scope === 'none') result.scope = 'pages';
      continue;
    }
    importers ??= buildImporters();
    const users = usersOf(file, importers);
    result.unitIncludes.add(`${relative(WEB_ROOT, dirname(file))}/**/*.spec.ts`);
    if (users.isShellUser || users.pages.size >= SITE_WIDE_PAGE_COUNT) {
      if (result.scope !== 'all') result.scope = 'site';
      result.reasons.push(
        `${path} (used by ${users.isShellUser ? 'the shell' : `${users.pages.size} pages`})`,
      );
    } else {
      for (const each of users.pages) result.pages.add(each);
      if (result.scope === 'none') result.scope = 'pages';
    }
  }
  return result;
}

function checkPagesTable() {
  const specs = new Set(
    readdirSync(join(WEB_ROOT, 'e2e')).filter((name) => name.endsWith('.spec.ts')),
  );
  const listed = [
    ...ALWAYS_SPECS,
    ...PER_ROUTE_SPECS,
    ...Object.values(PAGES).flatMap((page) => page.specs),
  ];
  const missing = listed.filter((name) => !specs.has(name));
  if (missing.length > 0) {
    throw new Error(`scripts/affected.mjs lists specs that no longer exist: ${missing.join(', ')}`);
  }
  for (const folder of readdirSync(APP_ROOT)) {
    if (
      statSync(join(APP_ROOT, folder)).isDirectory() &&
      folder !== 'shared' &&
      !(folder in PAGES)
    ) {
      throw new Error(`scripts/affected.mjs has no entry for the page folder src/app/${folder}/`);
    }
  }
}

function e2eArguments(result) {
  if (result.scope === 'none') return null;
  if (result.scope === 'all') return { specs: [], routes: undefined };
  if (result.scope === 'pages' && result.pages.size === 0 && result.changedSpecs.size === 0) {
    return null;
  }
  const specs = new Set([...ALWAYS_SPECS, ...result.changedSpecs]);
  const routes = new Set();
  const targets = [...result.pages].map((page) => PAGES[page]);
  for (const target of targets) {
    for (const spec of target.specs) specs.add(spec);
    for (const route of target.routes) routes.add(route);
  }
  let routeFilter;
  if (result.scope === 'site' || PER_ROUTE_SPECS.some((spec) => result.changedSpecs.has(spec))) {
    for (const spec of PER_ROUTE_SPECS) specs.add(spec);
    routeFilter = undefined;
  } else if (routes.size > 0) {
    for (const spec of PER_ROUTE_SPECS) specs.add(spec);
    routeFilter = [...routes].join(',');
  }
  if (result.scope === 'pages' && targets.length === 0 && result.changedSpecs.size > 0) {
    for (const spec of ALWAYS_SPECS) if (!result.changedSpecs.has(spec)) specs.delete(spec);
  }
  return { specs: [...specs].sort().map((spec) => `e2e/${spec}`), routes: routeFilter };
}

function matchesSpecs(include) {
  const path = join(WEB_ROOT, include.replace(/\/\*\*\/\*\.spec\.ts$/, ''));
  if (!existsSync(path)) return false;
  return statSync(path).isFile() || listFiles(path, (each) => each.endsWith('.spec.ts')).length > 0;
}

function unitArguments(result) {
  if (result.scope === 'all' || result.scope === 'site') return [];
  const includes = new Set(result.unitIncludes);
  for (const page of result.pages) includes.add(`src/app/${page}/**/*.spec.ts`);
  return [...includes].filter(matchesSpecs).sort();
}

function describe(result) {
  const lines = [
    `Affected tests: ${result.scope === 'none' ? 'none (no website change)' : result.scope}`,
  ];
  for (const reason of result.reasons) lines.push(`  because of ${reason}`);
  const targets = [...result.pages].sort();
  if (targets.length > 0) lines.push(`  pages: ${targets.join(', ')}`);
  return lines.join('\n');
}

function run(command, args, env = {}) {
  console.log(
    `$ ${[command, ...args].join(' ')}${env.PR_E2E_ROUTES ? `  (routes: ${env.PR_E2E_ROUTES})` : ''}`,
  );
  const outcome = spawnSync(command, args, {
    cwd: WEB_ROOT,
    stdio: 'inherit',
    env: { ...process.env, ...env },
  });
  process.exit(outcome.status ?? 1);
}

const [mode, ...flags] = process.argv.slice(2);
if (!['unit', 'e2e', 'plan'].includes(mode ?? '')) {
  console.error('usage: node scripts/affected.mjs <unit|e2e|plan> [--all]');
  process.exit(2);
}
const forceAll = flags.includes('--all');
if (process.env.PR_CHANGED_FILES === undefined && !forceAll) {
  console.error(
    'PR_CHANGED_FILES is not set: run scripts/run-affected.sh, or pass --all for every test.',
  );
  process.exit(2);
}
checkPagesTable();
const changed = (process.env.PR_CHANGED_FILES ?? '')
  .split('\n')
  .map((line) => line.trim())
  .filter(Boolean);
const result = plan(changed, forceAll);
console.log(describe(result));

if (mode === 'plan') {
  const e2e = e2eArguments(result);
  const unit = unitArguments(result);
  const unitText =
    result.scope === 'none' || (result.scope === 'pages' && unit.length === 0)
      ? 'none'
      : unit.join(' ') || 'every test';
  const e2eText = e2e === null ? 'none' : e2e.specs.join(' ') || 'every test';
  console.log(`  unit: ${unitText}`);
  console.log(`  e2e: ${e2eText}${e2e?.routes ? `  (routes: ${e2e.routes})` : ''}`);
  process.exit(0);
}
if (result.scope === 'none') {
  console.log('Nothing to run.');
  process.exit(0);
}
if (mode === 'unit') {
  const includes = unitArguments(result);
  if (result.scope === 'pages' && includes.length === 0) {
    console.log('No unit tests cover this change.');
    process.exit(0);
  }
  run('npx', ['ng', 'test', '--watch=false', ...includes.map((include) => `--include=${include}`)]);
} else {
  const e2e = e2eArguments(result);
  if (e2e === null) {
    console.log('No browser tests cover this change.');
    process.exit(0);
  }
  const build = spawnSync('npm', ['run', 'build'], { cwd: WEB_ROOT, stdio: 'inherit' });
  if (build.status !== 0) process.exit(build.status ?? 1);
  run('npx', ['playwright', 'test', ...e2e.specs], e2e.routes ? { PR_E2E_ROUTES: e2e.routes } : {});
}
