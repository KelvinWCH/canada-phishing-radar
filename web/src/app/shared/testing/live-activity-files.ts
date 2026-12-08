import type {
  LiveActivityFile,
  LookalikeSightingRecord,
  MinuteCount,
} from '../models/site-data.models';

const MILLISECONDS_PER_MINUTE = 60_000;

function toTimestamp(milliseconds: number): string {
  return new Date(milliseconds).toISOString().replace('.000Z', 'Z');
}

export function buildLookalikeSighting(
  overrides: Partial<LookalikeSightingRecord> = {},
): LookalikeSightingRecord {
  return {
    candidate_id: '0123456789ab',
    display_domain_name: 'polarpay-login[.]example',
    brand_id: 'polarpay',
    brand_display_name: 'PolarPay',
    match_kind: 'combo',
    seen_at: '2026-12-09T05:11:26Z',
    risk_score: 0.91,
    risk_level: 'high',
    reasons: [
      { feature: 'brand_with_phishing_word', label: "Brand word + 'login'", contribution: 1.2 },
      { feature: 'top_level_domain', label: 'Ends in .example', contribution: -0.3 },
    ],
    ...overrides,
  };
}

/**
 * A live.json written at `generatedAt`: `finishedMinuteCount` finished minutes of
 * `certificatesPerMinute` certificates each, then the current minute with `currentCertificates`.
 */
export function buildLiveActivityFile(
  options: {
    readonly generatedAt?: string;
    readonly finishedMinuteCount?: number;
    readonly certificatesPerMinute?: number;
    readonly currentCertificates?: number;
    readonly sightings?: readonly LookalikeSightingRecord[];
  } = {},
): LiveActivityFile {
  const generatedAt = options.generatedAt ?? '2026-12-09T05:11:52Z';
  const finishedMinuteCount = options.finishedMinuteCount ?? 59;
  const certificatesPerMinute = options.certificatesPerMinute ?? 9_000;
  const generatedAtMilliseconds = new Date(generatedAt).getTime();
  const currentStart =
    generatedAtMilliseconds - (generatedAtMilliseconds % MILLISECONDS_PER_MINUTE);
  const finishedMinutes: MinuteCount[] = Array.from(
    { length: finishedMinuteCount },
    (_unused, index) => ({
      minute_start: toTimestamp(
        currentStart - (finishedMinuteCount - index) * MILLISECONDS_PER_MINUTE,
      ),
      certificates: certificatesPerMinute,
      candidate_certificates: 0,
    }),
  );
  return {
    schema_version: 1,
    generated_at: generatedAt,
    finished_minutes: finishedMinutes,
    current_minute: {
      minute_start: toTimestamp(currentStart),
      certificates: options.currentCertificates ?? 7_800,
      candidate_certificates: 0,
    },
    newest_sightings: [...(options.sightings ?? [buildLookalikeSighting()])],
  };
}
