import { formatDateTime } from '../shared/formats/time-format';

/**
 * The About page's footer: "Build 4e9fae7, published Dec 13, 2026, 18:04 UTC", with either part
 * left out when the build didn't record it, or null when it recorded neither (the dev server).
 */
export function buildStampText(buildId: string | null, builtAt: string | null): string | null {
  const published = builtAt === null ? null : `published ${formatDateTime(builtAt)}`;
  if (buildId === null) {
    return published === null ? null : `P${published.slice(1)}`;
  }
  return published === null ? `Build ${buildId}` : `Build ${buildId}, ${published}`;
}
