import type { ExternalLinkKind } from '../../models/safe-link.models';
import {
  AUTHOR_PROFILE_URL,
  PROJECT_REPOSITORY_URL,
  REGULATOR_DOMAIN_NAMES,
} from '../../constants/safe-link.constants';

const HTTPS_LINK = /^https:\/\/[^\s"'<>\\]+$/;
const URLSCAN_RESULT_LINK =
  /^https:\/\/urlscan\.io\/result\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/?$/i;

/** The URL when it may become a link of this kind, otherwise null, so it is shown as text. */
export function toSafeLink(kind: ExternalLinkKind, url: string | null): string | null {
  if (url === null || !HTTPS_LINK.test(url)) {
    return null;
  }
  switch (kind) {
    case 'urlscan-result':
      return URLSCAN_RESULT_LINK.test(url) ? url : null;
    case 'regulator-page':
      return isRegulatorPage(url) ? url : null;
    case 'source-page':
      return url;
    case 'project-repository':
      return url === PROJECT_REPOSITORY_URL ? url : null;
    case 'author-profile':
      return url === AUTHOR_PROFILE_URL ? url : null;
  }
}

function isRegulatorPage(url: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  if (parsed.port !== '' || parsed.username !== '' || parsed.password !== '') {
    return false;
  }
  const host = parsed.hostname;
  return REGULATOR_DOMAIN_NAMES.some((name) => host === name || host.endsWith(`.${name}`));
}
