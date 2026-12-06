import type { CandidateRecord } from '../models/site-data.models';
import type { CandidateGroup } from '../models/candidate-groups.models';

function groupKeyOf(candidate: CandidateRecord): string {
  return candidate.registrable_domain_name ?? candidate.candidate_id;
}

function compareByScore(left: CandidateRecord, right: CandidateRecord): number {
  return right.risk_score - left.risk_score || left.candidate_id.localeCompare(right.candidate_id);
}

/** The groups, in the order each one's first candidate appears. */
export function groupByRegistrableDomainName(
  candidates: readonly CandidateRecord[],
): CandidateGroup[] {
  const hostsByKey = new Map<string, CandidateRecord[]>();
  for (const candidate of candidates) {
    const key = groupKeyOf(candidate);
    const hosts = hostsByKey.get(key);
    if (hosts === undefined) {
      hostsByKey.set(key, [candidate]);
    } else {
      hosts.push(candidate);
    }
  }
  const groups: CandidateGroup[] = [];
  for (const [key, hosts] of hostsByKey) {
    const [lead, ...others] = [...hosts].sort(compareByScore);
    if (lead !== undefined) {
      groups.push({ key, lead, others });
    }
  }
  return groups;
}

/** How many registrable domain names the candidates sit under. */
export function countRegistrableDomainNames(candidates: readonly CandidateRecord[]): number {
  return new Set(candidates.map(groupKeyOf)).size;
}
