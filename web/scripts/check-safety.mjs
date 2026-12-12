import { readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const webRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const sourceRoot = join(webRoot, 'src');
const nginxConfigPath = resolve(webRoot, '../deploy/jetson/docker/site-nginx.conf');

const LINK_ALLOWED_FILES = new Set([
  'src/app/shared/components/external-link/external-link.ts',
  'src/app/shared/components/external-link/external-link.html',
  'src/app/shared/components/sandbox-screenshot/sandbox-screenshot.ts',
  'src/app/shared/components/sandbox-screenshot/sandbox-screenshot.html',
]);

const OBJECT_URL_ALLOWED_FILES = new Set(['src/app/shared/services/csv-download.service.ts']);

const REQUEST_ALLOWED_FILES = new Set([
  'src/app/app.config.ts',
  'src/app/shared/services/site-data-loader.service.ts',
]);

const BANNED_PATTERNS = [
  {
    pattern:
      /\bwindow\.open\s*\(|\blocation\.(?:assign|replace)\s*\(|\b(?:window|document|globalThis|self|top)\.location\s*=(?!=)/,
    reason: 'navigation from code (window.open, location.assign/replace, location =)',
  },
  { pattern: /\binnerHTML\b|\bouterHTML\b/, reason: 'HTML sink (innerHTML/outerHTML)' },
  { pattern: /\binsertAdjacentHTML\b/, reason: 'HTML sink (insertAdjacentHTML)' },
  { pattern: /bypassSecurityTrust/, reason: 'bypassSecurityTrust* disables Angular sanitizing' },
  { pattern: /\bDomSanitizer\b/, reason: 'DomSanitizer is not needed and invites bypasses' },
  { pattern: /<iframe\b/i, reason: 'iframes are not allowed' },
  { pattern: /\beval\s*\(/, reason: 'eval is not allowed' },
  { pattern: /\bnew\s+Function\s*\(/, reason: 'new Function is not allowed' },
  { pattern: /\bdocument\.write\b/, reason: 'document.write is not allowed' },
];

const LINK_ATTRIBUTE = '(?:href|src|srcset|xlink:href|formaction|action|ping|poster)';
const LINK_BINDING = new RegExp(
  `\\[\\(?(?:attr\\.)?${LINK_ATTRIBUTE}\\)?\\]|\\bbind(?:on)?-(?:attr\\.)?${LINK_ATTRIBUTE}\\b|` +
    `\\b${LINK_ATTRIBUTE}\\s*=\\s*(?:"[^"]*\\{\\{|'[^']*\\{\\{)`,
  'i',
);
const CSS_URL = /\burl\s*\(/i;
const TEMPLATE_CSS_URL = /(?<![\w.$])url\s*\((?!\s*\))/i;
const OBJECT_URL_OR_LINK_ADDRESS = new RegExp(
  '\\bcreateObjectURL\\b|\\.(?:href|src|srcset|download)\\s*=(?!=)|' +
    `\\bset(?:Attribute(?:NS)?|Property)\\s*\\([^;]*?['"\`]${LINK_ATTRIBUTE}['"\`]`,
  'i',
);
const REQUEST =
  /\bfetch\s*\(|\bXMLHttpRequest\b|\bWebSocket\b|\bEventSource\b|\bsendBeacon\b|\bHttpClient\b|\bhttpResource\b/;

const failures = [];

function walk(directory) {
  const files = [];
  for (const name of readdirSync(directory)) {
    const path = join(directory, name);
    if (statSync(path).isDirectory()) {
      files.push(...walk(path));
    } else {
      files.push(path);
    }
  }
  return files;
}

function stripComments(text) {
  let code = '';
  let quote = '';
  let index = 0;
  while (index < text.length) {
    const character = text[index];
    const next = text[index + 1] ?? '';
    if (character === '\\') {
      code += character + next;
      index += 2;
    } else if (quote !== '') {
      code += character;
      if (character === quote || (character === '\n' && quote !== '`')) {
        quote = '';
      }
      index += 1;
    } else if (character === '/' && next === '/') {
      const end = text.indexOf('\n', index);
      index = end === -1 ? text.length : end;
    } else if (character === '/' && next === '*') {
      const end = text.indexOf('*/', index + 2);
      if (end === -1) {
        return code + text.slice(index);
      }
      index = end + 2;
    } else {
      if (character === "'" || character === '"' || character === '`') {
        quote = character;
      }
      code += character;
      index += 1;
    }
  }
  return code;
}

function findSourceProblems(name, rawText) {
  const problems = [];
  const text = name.endsWith('.html') ? rawText : stripComments(rawText);
  if (/\.(ts|html)$/.test(name) && !name.endsWith('.spec.ts')) {
    for (const { pattern, reason } of BANNED_PATTERNS) {
      if (pattern.test(text)) {
        problems.push(reason);
      }
    }
    if (LINK_BINDING.test(text) && !LINK_ALLOWED_FILES.has(name)) {
      problems.push('href/src bindings belong in ExternalLink or SandboxScreenshot only');
    }
    if (OBJECT_URL_OR_LINK_ADDRESS.test(text) && !OBJECT_URL_ALLOWED_FILES.has(name)) {
      problems.push('object URLs and link addresses set in code belong in CsvDownload only');
    }
    if (REQUEST.test(text) && !REQUEST_ALLOWED_FILES.has(name)) {
      problems.push('requests belong in SiteDataLoader only');
    }
  }
  const styles = /\.(scss|css)$/.test(name)
    ? text
    : (text.match(/styles:\s*`[\s\S]*?`/g) ?? []).join('\n');
  if (CSS_URL.test(styles) || (name.endsWith('.html') && TEMPLATE_CSS_URL.test(text))) {
    problems.push('url() in styles would load a resource');
  }
  return problems;
}

function checkSources() {
  const files = walk(sourceRoot).filter(
    (path) => /\.(ts|html|scss|css)$/.test(path) && !path.includes(`${join('app', 'contract')}`),
  );
  for (const path of files) {
    const name = relative(webRoot, path).split('\\').join('/');
    for (const problem of findSourceProblems(name, readFileSync(path, 'utf8'))) {
      failures.push(`${name}: ${problem}`);
    }
  }
}

const SELF_TEST_CASES = [
  { name: 'src/app/a.html', text: '<a href="https://{{ name }}">x</a>', isCaught: true },
  { name: 'src/app/a.html', text: "<img src='/shots/{{ path }}' alt='' />", isCaught: true },
  { name: 'src/app/a.html', text: '<a [attr.href]="name">x</a>', isCaught: true },
  { name: 'src/app/a.html', text: '<a bind-href="name">x</a>', isCaught: true },
  { name: 'src/app/a.html', text: '<a bind-attr.href="name">x</a>', isCaught: true },
  { name: 'src/app/a.html', text: '<a bindon-href="name">x</a>', isCaught: true },
  { name: 'src/app/a.html', text: '<a [(href)]="name">x</a>', isCaught: true },
  { name: 'src/app/a.html', text: '<img bind-SRC="path" alt="" />', isCaught: true },
  {
    name: 'src/app/a.html',
    text: "<div [style.background-image]=\"'url(' + name + ')'\"></div>",
    isCaught: true,
  },
  {
    name: 'src/app/a.html',
    text: "<div [style]=\"{ background: 'URL(' + name + ')' }\"></div>",
    isCaught: true,
  },
  { name: 'src/app/a.html', text: '<div style="background: url(/x.png)"></div>', isCaught: true },
  {
    name: 'src/app/a.ts',
    text: "this.renderer.setAttribute(this.host, 'href', name);",
    isCaught: true,
  },
  { name: 'src/app/a.ts', text: "anchor.setAttribute('HREF', name);", isCaught: true },
  {
    name: 'src/app/a.ts',
    text: "anchor.setAttributeNS(null, 'xlink:href', name);",
    isCaught: true,
  },
  {
    name: 'src/app/a.ts',
    text: "this.renderer.setProperty(anchor, 'href', name);",
    isCaught: true,
  },
  { name: 'src/app/a.ts', text: 'anchor.href = name;', isCaught: true },
  { name: 'src/app/a.ts', text: 'window.open(name);', isCaught: true },
  { name: 'src/app/a.ts', text: 'location.assign(name);', isCaught: true },
  { name: 'src/app/a.ts', text: 'window.location = name;', isCaught: true },
  { name: 'src/app/a.ts', text: 'void fetch(name);', isCaught: true },
  { name: 'src/app/a.ts', text: "const slashes = '//'; host.innerHTML = name;", isCaught: true },
  {
    name: 'src/app/a.ts',
    text: "const glob = 'src/*'; host.innerHTML = name; // */",
    isCaught: true,
  },
  { name: 'src/app/a.scss', text: '.x { background: url(/x.png); }', isCaught: true },
  {
    name: 'src/app/a.ts',
    text: '// never host.innerHTML = name\n/* nor eval(name) */\nexport const scheme = /^https?:\\/\\//;',
    isCaught: false,
  },
  {
    name: 'src/app/a.html',
    text: '<a [routerLink]="[\'/candidates\', id]">Open</a>',
    isCaught: false,
  },
  {
    name: 'src/app/a.html',
    text: '<app-external-link [url]="source.url" kind="source" [label]="link.url()" />',
    isCaught: false,
  },
  { name: 'src/app/a.html', text: '<span bind-title="label">x</span>', isCaught: false },
  { name: 'src/app/a.ts', text: "popover.style.setProperty('--shift', '0px');", isCaught: false },
  { name: 'src/app/a.ts', text: "meta?.setAttribute('content', color);", isCaught: false },
];

function checkTheChecks() {
  for (const { name, text, isCaught } of SELF_TEST_CASES) {
    if (findSourceProblems(name, text).length > 0 !== isCaught) {
      failures.push(
        `self-test: ${isCaught ? 'missed' : 'wrongly flagged'} ${JSON.stringify(text)}`,
      );
    }
  }
}

function parsePolicy(policy) {
  const directives = new Map();
  for (const part of policy.split(';')) {
    const [directive, ...values] = part.trim().split(/\s+/);
    if (directive) {
      directives.set(directive, values.join(' '));
    }
  }
  return directives;
}

function checkPolicy() {
  const indexHtml = readFileSync(join(sourceRoot, 'index.html'), 'utf8');
  const metaMatch = indexHtml.match(/http-equiv="Content-Security-Policy"\s+content="([^"]+)"/);
  if (!metaMatch) {
    failures.push('src/index.html: Content-Security-Policy meta tag is missing');
    return;
  }
  const metaPolicy = parsePolicy(metaMatch[1]);
  let nginxConfig;
  try {
    nginxConfig = readFileSync(nginxConfigPath, 'utf8');
  } catch {
    failures.push('deploy/jetson/docker/site-nginx.conf is missing');
    return;
  }
  const headerMatch = nginxConfig.match(
    /add_header\s+Content-Security-Policy\s+"([^"]+)"\s+always;/,
  );
  if (!headerMatch) {
    failures.push('site-nginx.conf: Content-Security-Policy header (with "always") is missing');
    return;
  }
  const headerPolicy = parsePolicy(headerMatch[1]);
  if (headerPolicy.get('frame-ancestors') !== "'none'") {
    failures.push("site-nginx.conf: the header must add frame-ancestors 'none'");
  }
  headerPolicy.delete('frame-ancestors');
  const metaText = [...metaPolicy]
    .map(([key, value]) => `${key} ${value}`)
    .sort()
    .join('; ');
  const headerText = [...headerPolicy]
    .map(([key, value]) => `${key} ${value}`)
    .sort()
    .join('; ');
  if (metaText !== headerText) {
    failures.push(
      `CSP differs between index.html and site-nginx.conf:\n  meta:   ${metaText}\n  header: ${headerText}`,
    );
  }
  for (const [directive, value] of metaPolicy) {
    if (/unsafe-eval|wasm-unsafe-eval|https?:|\*/.test(value)) {
      failures.push(`CSP ${directive} allows eval or another origin: ${value}`);
    }
    if (directive.startsWith('script-src') && /unsafe-inline/.test(value)) {
      failures.push('CSP script-src must not allow unsafe-inline');
    }
  }
  if (metaPolicy.get('default-src') !== "'self'") {
    failures.push("CSP default-src must be 'self'");
  }
}

function checkProductionAssets() {
  const workspace = JSON.parse(readFileSync(join(webRoot, 'angular.json'), 'utf8'));
  for (const project of Object.values(workspace.projects)) {
    const build = project.architect?.build;
    const productionAssets = [
      ...(build?.options?.assets ?? []),
      ...(build?.configurations?.production?.assets ?? []),
    ];
    if (JSON.stringify(productionAssets).includes('demo-site-data')) {
      failures.push('angular.json: the production build must not include the demo dataset');
    }
  }
}

const WORKER_CONFIG_KEYS = new Set(['name', 'compatibility_date', 'assets']);
const WORKER_ASSET_KEYS = new Set(['directory', 'not_found_handling']);

function checkWorkerConfig() {
  const config = JSON.parse(readFileSync(join(webRoot, 'wrangler.json'), 'utf8'));
  for (const key of Object.keys(config)) {
    if (!WORKER_CONFIG_KEYS.has(key)) {
      failures.push(
        `wrangler.json: "${key}" would add code, a binding or a route to the static site`,
      );
    }
  }
  const assets = config.assets ?? {};
  for (const key of Object.keys(assets)) {
    if (!WORKER_ASSET_KEYS.has(key)) {
      failures.push(`wrangler.json: assets."${key}" is not allowed`);
    }
  }
  if (assets.directory !== './dist/web/browser') {
    failures.push(
      'wrangler.json: assets.directory must be the production build, ./dist/web/browser',
    );
  }
  if (assets.not_found_handling !== 'single-page-application') {
    failures.push('wrangler.json: assets.not_found_handling must be single-page-application');
  }
}

checkTheChecks();
checkSources();
checkPolicy();
checkProductionAssets();
checkWorkerConfig();

if (failures.length > 0) {
  console.error(`Safety check failed:\n- ${failures.join('\n- ')}`);
  process.exit(1);
}
console.log('Safety check passed.');
