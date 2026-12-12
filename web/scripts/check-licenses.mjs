#!/usr/bin/env node
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const WEB_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

const ALLOWED_LICENSES = new Set([
  'MIT',
  'ISC',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'Apache-2.0',
  '0BSD',
  'CC0-1.0',
  'Unlicense',
]);

const DEV_ONLY_LICENSES = new Set([
  'MPL-2.0',
  'BlueOak-1.0.0',
  'MIT-0',
  'Python-2.0',
  'PSF-2.0',
  'CC-BY-3.0',
  'CC-BY-4.0',
]);

const FONT_PACKAGES_ALLOWED_OFL = new Set([
  '@fontsource-variable/jetbrains-mono',
  '@fontsource-variable/jost',
]);

const REVIEWED_LICENSE_FILES = new Map([
  [
    'primeng@21.1.10',
    {
      file: 'LICENSE.md',
      mustContain: ['PRIMENG COMMUNITY VERSIONS LICENSE', 'The MIT License (MIT)'],
      treatAs: 'MIT',
    },
  ],
]);

const PINNED_VERSIONS = new Map([
  ['primeng', '21.1.10'],
  ['@primeuix/themes', '2.0.3'],
  ['primeicons', '7.0.0'],
]);

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

function packageNameFromLockKey(lockKey) {
  const marker = 'node_modules/';
  return lockKey.slice(lockKey.lastIndexOf(marker) + marker.length);
}

function declaredLicense(packageJson, lockEntry) {
  const license = packageJson?.license ?? lockEntry.license;
  if (typeof license === 'string') {
    return license.trim();
  }
  if (license && typeof license === 'object' && typeof license.type === 'string') {
    return license.type.trim();
  }
  const legacy = packageJson?.licenses;
  if (Array.isArray(legacy) && legacy.length > 0) {
    return legacy.map((entry) => entry.type).join(' OR ');
  }
  return null;
}

function isExpressionAllowed(expression, isAllowedId) {
  const alternatives = expression.replace(/[()]/g, ' ').split(/\s+OR\s+/i);
  return alternatives.some((alternative) =>
    alternative
      .split(/\s+AND\s+/i)
      .map((part) => part.trim())
      .filter((part) => part.length > 0)
      .every((part) => isAllowedId(part)),
  );
}

function reviewedLicense(name, version, packageDirectory) {
  const review = REVIEWED_LICENSE_FILES.get(`${name}@${version}`);
  if (!review || version.includes('lts')) {
    return null;
  }
  const licensePath = join(packageDirectory, review.file);
  if (!existsSync(licensePath)) {
    return null;
  }
  const text = readFileSync(licensePath, 'utf8');
  return review.mustContain.every((needle) => text.includes(needle)) ? review.treatAs : null;
}

function checkPackage(lockKey, lockEntry) {
  const name = packageNameFromLockKey(lockKey);
  const packageDirectory = join(WEB_ROOT, lockKey);
  const packageJsonPath = join(packageDirectory, 'package.json');
  const isInstalled = existsSync(packageJsonPath);
  const packageJson = isInstalled ? readJson(packageJsonPath) : null;
  const version = packageJson?.version ?? lockEntry.version ?? '?';
  const isDevOnly = lockEntry.dev === true || lockEntry.devOptional === true;
  let license = declaredLicense(packageJson, lockEntry);

  if (license && /primeui/i.test(license)) {
    return { name, version, license, problem: 'the PrimeUI license is never allowed' };
  }
  if (license && /^SEE LICENSE IN/i.test(license)) {
    license = isInstalled ? reviewedLicense(name, version, packageDirectory) : null;
    if (!license) {
      return { name, version, license: 'SEE LICENSE IN …', problem: 'unreviewed license file' };
    }
  }
  if (!license) {
    return isInstalled
      ? { name, version, license: 'none', problem: 'no license declared' }
      : { name, version, license: 'not installed', skipped: true };
  }
  const isAllowedId = (id) =>
    ALLOWED_LICENSES.has(id) ||
    (isDevOnly && DEV_ONLY_LICENSES.has(id)) ||
    (id === 'OFL-1.1' && FONT_PACKAGES_ALLOWED_OFL.has(name));
  if (!isExpressionAllowed(license, isAllowedId)) {
    const scope = isDevOnly ? 'dev' : 'runtime';
    return { name, version, license, problem: `license not allowed for a ${scope} package` };
  }
  return { name, version, license, isDevOnly };
}

function checkPinnedVersions(rootPackage) {
  const problems = [];
  const declared = { ...rootPackage.dependencies, ...rootPackage.devDependencies };
  for (const [name, version] of PINNED_VERSIONS) {
    if (declared[name] !== version) {
      problems.push(`${name} must stay pinned at exactly ${version} (found ${declared[name]})`);
    }
  }
  for (const [section, entries] of Object.entries({
    dependencies: rootPackage.dependencies ?? {},
    devDependencies: rootPackage.devDependencies ?? {},
  })) {
    for (const [name, range] of Object.entries(entries)) {
      if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(range)) {
        problems.push(`${section}.${name} must be an exact version (found "${range}")`);
      }
    }
  }
  return problems;
}

function main() {
  const lock = readJson(join(WEB_ROOT, 'package-lock.json'));
  const rootPackage = readJson(join(WEB_ROOT, 'package.json'));
  const results = Object.entries(lock.packages ?? {})
    .filter(([lockKey]) => lockKey.startsWith('node_modules/'))
    .map(([lockKey, entry]) => checkPackage(lockKey, entry));

  const failures = results.filter((result) => result.problem);
  const pinProblems = checkPinnedVersions(rootPackage);
  const countByLicense = new Map();
  for (const result of results.filter((entry) => !entry.problem && !entry.skipped)) {
    countByLicense.set(result.license, (countByLicense.get(result.license) ?? 0) + 1);
  }

  const checkedCount = results.filter((entry) => !entry.skipped).length;
  console.log(`Checked ${checkedCount} installed packages.`);
  for (const [license, count] of [...countByLicense].sort((a, b) => b[1] - a[1])) {
    console.log(`  ${String(count).padStart(5)}  ${license}`);
  }
  for (const failure of failures) {
    console.error(
      `NOT ALLOWED  ${failure.name}@${failure.version}  ${failure.license}: ${failure.problem}`,
    );
  }
  for (const problem of pinProblems) {
    console.error(`PIN  ${problem}`);
  }
  if (failures.length > 0 || pinProblems.length > 0) {
    process.exitCode = 1;
    return;
  }
  console.log('All licenses allowed.');
}

main();
