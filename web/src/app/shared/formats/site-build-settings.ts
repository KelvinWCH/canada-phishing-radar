import {
  BUILD_ID_META_NAME,
  BUILT_AT_META_NAME,
  CONTACT_META_NAME,
  DATA_URL_META_NAME,
  DEFAULT_DATA_URL,
  LOOPBACK_HOSTS,
} from '../constants/site-build-settings.constants';
import type { BuildSettings } from '../models/site-build-settings.models';

const SAME_ORIGIN_PATH_PATTERN = /^(?:\/[a-z0-9][a-z0-9-]*)+\/$/;
const CONTACT_PATTERN = /^[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}$/;
const BUILD_ID_PATTERN = /^[0-9a-f]{7}$/;
const BUILT_AT_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

/** The data address a build's meta element names, or the default "/site-data/". */
export function parseDataUrl(raw: string | null | undefined): string {
  const value = raw?.trim() ?? '';
  if (SAME_ORIGIN_PATH_PATTERN.test(value)) {
    return value;
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return DEFAULT_DATA_URL;
  }
  const isAllowedScheme =
    url.protocol === 'https:' || (url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname));
  const isPlain =
    url.username === '' && url.password === '' && url.search === '' && url.hash === '';
  if (!isAllowedScheme || !isPlain || !url.pathname.endsWith('/') || value !== url.href) {
    return DEFAULT_DATA_URL;
  }
  return url.href;
}

/** The corrections address, when the meta element holds one plain email address; otherwise null. */
export function parseContact(raw: string | null | undefined): string | null {
  const value = raw?.trim() ?? '';
  return CONTACT_PATTERN.test(value) ? value : null;
}

/**
 * The short commit the build was made from, when the meta element holds seven hex characters;
 * otherwise null.
 */
export function parseBuildId(raw: string | null | undefined): string | null {
  const value = raw?.trim() ?? '';
  return BUILD_ID_PATTERN.test(value) ? value : null;
}

/**
 * When the build was made, when the meta element holds a real ISO time in UTC to the second;
 * otherwise null.
 */
export function parseBuiltAt(raw: string | null | undefined): string | null {
  const value = raw?.trim() ?? '';
  if (!BUILT_AT_PATTERN.test(value)) {
    return null;
  }
  const time = new Date(value);
  return Number.isNaN(time.getTime()) || time.toISOString().slice(0, 19) !== value.slice(0, 19)
    ? null
    : value;
}

/** The origin data is fetched from, for the CSP, or null when it is our own. */
export function dataOrigin(dataUrl: string): string | null {
  return dataUrl.startsWith('/') ? null : new URL(dataUrl).origin;
}

/**
 * Reads the build's meta elements: the LAN build has only the default data address and the build
 * time; the public build adds the bucket's address, its commit and maybe a contact.
 */
export function readSiteBuildSettings(document: Pick<Document, 'querySelector'>): BuildSettings {
  const contentOf = (name: string): string | null =>
    document.querySelector<HTMLMetaElement>(`meta[name="${name}"]`)?.content ?? null;
  return {
    dataUrl: parseDataUrl(contentOf(DATA_URL_META_NAME)),
    contact: parseContact(contentOf(CONTACT_META_NAME)),
    buildId: parseBuildId(contentOf(BUILD_ID_META_NAME)),
    builtAt: parseBuiltAt(contentOf(BUILT_AT_META_NAME)),
  };
}
