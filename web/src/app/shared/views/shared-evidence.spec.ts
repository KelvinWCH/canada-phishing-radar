import type { CandidateRecord, PageFacts } from '../models/site-data.models';
import { buildCandidateRecord } from '../testing/candidate-records';
import {
  countSharingCandidates,
  describeSharedCount,
  isSharingFact,
  readSharedValue,
} from './shared-evidence';
import { SHARED_FACTS, SHARED_FACT_LABELS } from '../constants/shared-evidence.constants';

function buildPage(title: string | null): PageFacts {
  return {
    brand_match: null,
    captured_at: null,
    has_login_form: null,
    destination: null,
    form_targets: [],
    code: null,
    screenshot: null,
    title,
    urlscan_result_url: null,
  };
}

function buildSharingCandidate(
  candidateId: string,
  facts: { asn?: number | null; registrar?: string | null; title?: string | null },
): CandidateRecord {
  return buildCandidateRecord({
    candidate_id: candidateId,
    hosting: facts.asn === undefined ? null : { asn: facts.asn, asn_name: null, country: null },
    registration:
      facts.registrar === undefined
        ? null
        : { age_days: null, registered_on: null, registrar: facts.registrar },
    page: facts.title === undefined ? null : buildPage(facts.title),
  });
}

const reference = buildSharingCandidate('00000000000a', {
  asn: 64500,
  registrar: 'Demo Names LLC',
  title: 'Sign in · PolarPay',
});
const candidates = [
  reference,
  buildSharingCandidate('00000000000b', {
    asn: 64500,
    registrar: '  demo names llc ',
    title: 'Welcome',
  }),
  buildSharingCandidate('00000000000c', {
    asn: 64501,
    registrar: null,
    title: 'sign in · polarpay',
  }),
  buildSharingCandidate('00000000000d', {}),
];

describe('shared evidence', () => {
  it('reads each fact as compared, ignoring case and spaces in text', () => {
    expect(readSharedValue(reference, 'asn')).toBe('64500');
    expect(readSharedValue(reference, 'registrar')).toBe('demo names llc');
    expect(readSharedValue(reference, 'page_title')).toBe('sign in · polarpay');
  });

  it('reads an unknown or blank fact as null', () => {
    const unknown = buildSharingCandidate('00000000000e', {
      asn: null,
      registrar: ' ',
      title: null,
    });
    for (const fact of SHARED_FACTS) {
      expect(readSharedValue(unknown, fact)).toBeNull();
      expect(readSharedValue(buildSharingCandidate('00000000000f', {}), fact)).toBeNull();
    }
  });

  it('counts the other candidates with the same known value, never the candidate itself', () => {
    expect(countSharingCandidates(reference, candidates)).toEqual({
      asn: 1,
      registrar: 1,
      page_title: 1,
    });
    expect(isSharingFact(reference, reference, 'asn')).toBe(false);
  });

  it('never counts an unknown value as shared', () => {
    const unknown = buildSharingCandidate('00000000000e', {});
    expect(countSharingCandidates(unknown, [...candidates, unknown])).toEqual({
      asn: 0,
      registrar: 0,
      page_title: 0,
    });
  });

  it('says how many other candidates share a fact, and nothing for none', () => {
    expect(describeSharedCount(0)).toBeNull();
    expect(describeSharedCount(1)).toBe('Shared with 1 other candidate');
    expect(describeSharedCount(12)).toBe('Shared with 12 other candidates');
  });

  it('labels every fact for the list', () => {
    expect(SHARED_FACTS.map((fact) => SHARED_FACT_LABELS[fact])).toEqual([
      'Same network as',
      'Same registrar as',
      'Same page title as',
    ]);
  });
});
