import { buildHeadline, describeLiveStatus } from '../shared/components/live-stream-view';
import type {
  CandidateRecord,
  LiveActivityFile,
  LookalikeSightingRecord,
} from '../shared/models/site-data.models';
import { isCandidateId } from '../shared/formats/candidate-id';
import type {
  NetworkLiveStatus,
  NetworkScope,
  NetworkSighting,
} from '../shared/models/network-model.models';
import { MAX_MAP_SIGHTINGS } from './constants/network-page-view.constants';

/** The candidate to open the map on (`?focus=`), or null for none or a malformed value. */
export function parseMapFocus(raw: string | null | undefined): string | null {
  return isCandidateId(raw) ? raw : null;
}

/**
 * The map's scope when its address names none: the names with signs of phishing, unless it opens on
 * a published name without them, which only every name holds.
 */
export function findDefaultMapScope(
  focusId: string | null,
  candidates: readonly CandidateRecord[] | null,
): NetworkScope {
  const focus =
    focusId === null
      ? undefined
      : candidates?.find((candidate) => candidate.candidate_id === focusId);
  return focus === undefined || focus.assessment.outcome === 'phishing_signs' ? 'signal' : 'all';
}

/**
 * The scope to show (`?scope=`): every name for `all`, and for `campaigns`, the address of the
 * map's old campaigns-only view (every name holds the campaigns); signs of phishing for `signal`;
 * else the default.
 */
export function parseMapScope(
  raw: string | null | undefined,
  fallback: NetworkScope,
): NetworkScope {
  if (raw === 'all' || raw === 'campaigns') {
    return 'all';
  }
  return raw === 'signal' ? 'signal' : fallback;
}

/** The `scope` query parameter that keeps a scope: absent when it is the default anyway. */
export function toScopeParam(scope: NetworkScope, fallback: NetworkScope): string | null {
  return scope === fallback ? null : scope;
}

/** The live sightings the map keeps, with a new read of live.json folded in, oldest first. */
export function mergeLiveSightings(
  kept: readonly NetworkSighting[] | null,
  file: LiveActivityFile,
): readonly NetworkSighting[] {
  const knownIds = new Set(kept?.map((sighting) => sighting.id));
  const added: NetworkSighting[] = [];
  for (const record of file.newest_sightings) {
    if (!knownIds.has(record.candidate_id)) {
      knownIds.add(record.candidate_id);
      added.push(toNetworkSighting(record, kept !== null));
    }
  }
  if (kept !== null && added.length === 0) {
    return kept;
  }
  return [...(kept ?? []), ...added]
    .sort((a, b) => a.seenAt - b.seenAt || a.id.localeCompare(b.id))
    .slice(-MAX_MAP_SIGHTINGS);
}

/** The stream's status on the map: "Live" with its rate a minute, or why it is not live. */
export function buildMapLiveStatus(
  latest: LiveActivityFile | null,
  hasPolled: boolean,
  now: string,
): NetworkLiveStatus {
  const status = describeLiveStatus(latest, hasPolled, now);
  if (status.kind !== 'live' || latest === null) {
    return { kind: status.kind, text: status.text, rateText: null };
  }
  const headline = buildHeadline(latest, false);
  return {
    kind: 'live',
    text: 'Live',
    rateText:
      headline.rateText === null
        ? null
        : `${headline.isRateEstimate ? 'about ' : ''}${headline.rateText} certificates a minute`,
  };
}

function toNetworkSighting(record: LookalikeSightingRecord, isFresh: boolean): NetworkSighting {
  return {
    id: record.candidate_id,
    label: record.display_domain_name,
    brandId: record.brand_id,
    brandName: record.brand_display_name,
    matchKind: record.match_kind,
    seenAt: Date.parse(record.seen_at),
    isFresh,
  };
}
