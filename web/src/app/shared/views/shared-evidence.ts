import type { CandidateRecord } from '../models/site-data.models';
import { formatCount } from '../formats/number-format';
import type { SharedFact } from '../models/shared-evidence.models';

function normalizeText(text: string | null | undefined): string | null {
  const normalized = (text ?? '').trim().toLowerCase();
  return normalized === '' ? null : normalized;
}

/** The fact's value as compared between candidates, or null when it is unknown. */
export function readSharedValue(candidate: CandidateRecord, fact: SharedFact): string | null {
  switch (fact) {
    case 'asn': {
      const asn = candidate.hosting?.asn ?? null;
      return asn === null ? null : asn.toString();
    }
    case 'registrar':
      return normalizeText(candidate.registration?.registrar);
    case 'page_title':
      return normalizeText(candidate.page?.title);
  }
}

/** Whether `other` is another candidate with the same known value as `reference`. */
export function isSharingFact(
  reference: CandidateRecord,
  other: CandidateRecord,
  fact: SharedFact,
): boolean {
  if (other.candidate_id === reference.candidate_id) {
    return false;
  }
  const value = readSharedValue(reference, fact);
  return value !== null && readSharedValue(other, fact) === value;
}

/** How many other candidates share each fact with `reference`. */
export function countSharingCandidates(
  reference: CandidateRecord,
  candidates: readonly CandidateRecord[],
): Readonly<Record<SharedFact, number>> {
  const countFor = (fact: SharedFact): number =>
    candidates.filter((other) => isSharingFact(reference, other, fact)).length;
  return {
    asn: countFor('asn'),
    registrar: countFor('registrar'),
    page_title: countFor('page_title'),
  };
}

/** "Shared with 3 other candidates", or null when no other candidate shares it. */
export function describeSharedCount(count: number): string | null {
  if (count <= 0) {
    return null;
  }
  return count === 1
    ? 'Shared with 1 other candidate'
    : `Shared with ${formatCount(count)} other candidates`;
}
