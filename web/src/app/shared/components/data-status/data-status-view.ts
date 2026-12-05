import type { SiteManifest } from '../../models/site-data.models';
import type { DataStatusText } from '../../models/data-status-view.models';
import { PAUSED_AFTER_MILLISECONDS } from '../../constants/data-status-view.constants';
import { formatDateTime, formatTimeAgo, parseUtc } from '../../formats/time-format';

/** How fresh the header says the data is. */
export function describeDataStatus(
  manifest: Pick<SiteManifest, 'dataset_kind' | 'generated_at'>,
  now: string,
): DataStatusText {
  const ago = formatTimeAgo(manifest.generated_at, now);
  const publishedAt = formatDateTime(manifest.generated_at);
  const elapsedMilliseconds = parseUtc(now).getTime() - parseUtc(manifest.generated_at).getTime();
  const isPaused =
    manifest.dataset_kind === 'live' && elapsedMilliseconds > PAUSED_AFTER_MILLISECONDS;
  return isPaused
    ? {
        isPaused,
        text: `Paused · updated ${ago}`,
        title: `Nothing new published since ${publishedAt}. The radar publishes every 15 minutes, so it is off or offline for now.`,
      }
    : { isPaused, text: `Updated ${ago}`, title: `Published ${publishedAt}` };
}
