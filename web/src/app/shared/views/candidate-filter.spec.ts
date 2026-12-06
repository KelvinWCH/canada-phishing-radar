import type { CandidateRecord } from '../models/site-data.models';
import { buildAssessment, buildCandidateRecord } from '../testing/candidate-records';
import {
  ASSESSMENT_CHOICES,
  DEFAULT_FILTER,
  countHiddenAsLegitimate,
  describeHiddenLegitimate,
  describeLinkedFilters,
  filterCandidates,
  isFilterActive,
  normalizeSearch,
  parseCandidateFilter,
  toQueryParams,
  toSharedQueryParams,
} from './candidate-filter';
import {
  ASSESSMENT_CHOICE_LABELS,
  PAGE_FACT_CHOICES,
  PAGE_FACT_CHOICE_LABELS,
} from '../constants/candidate-filter.constants';
import type { PageFactChoice } from '../models/candidate-filter.models';

const NOW = '2026-12-09T05:12:00Z';

const candidates = [
  buildCandidateRecord({
    candidate_id: '000000000001',
    display_domain_name: 'polarpay-login[.]example',
    risk_level: 'high',
    first_seen_at: '2026-12-09T01:00:00Z',
    assessment: buildAssessment('phishing_signs'),
  }),
  buildCandidateRecord({
    candidate_id: '000000000002',
    display_domain_name: 'lumenbank-secure[.]test',
    brand_id: 'lumen-bank',
    brand_display_name: 'Lumen Bank',
    matched_text: 'lumenbank',
    match_kind: 'typo',
    sources: ['phishunt'],
    first_seen_at: '2026-12-01T00:00:00Z',
  }),
  buildCandidateRecord({
    candidate_id: '000000000003',
    display_domain_name: 'cedar-wallet[.]invalid',
    brand_id: 'cedar-wallet',
    brand_display_name: 'Cedar Wallet',
    matched_text: 'cedarwallet',
    risk_level: 'low',
    first_seen_at: '2026-10-01T00:00:00Z',
  }),
  buildCandidateRecord({
    candidate_id: '000000000004',
    display_domain_name: 'polarpay[.]staffportal[.]example',
    match_kind: 'brand_in_subdomain',
    risk_level: 'high',
    first_seen_at: '2026-12-08T22:00:00Z',
    assessment: buildAssessment('probably_legitimate'),
  }),
  buildCandidateRecord({
    candidate_id: '000000000005',
    display_domain_name: 'polarpay[.]deskbooking[.]example',
    match_kind: 'brand_in_subdomain',
    risk_level: 'medium',
    first_seen_at: '2026-11-20T00:00:00Z',
    assessment: buildAssessment('probably_legitimate'),
  }),
];

function idsOf(records: readonly { candidate_id: string }[]): string[] {
  return records.map((record) => record.candidate_id);
}

describe('parseCandidateFilter', () => {
  it('reads known values from the query parameters', () => {
    expect(
      parseCandidateFilter({
        level: 'high',
        source: 'phishunt',
        matchKind: 'typo',
        period: '7d',
        brand: 'polarpay',
        assessment: 'unclear',
      }),
    ).toEqual({
      search: '',
      brandId: 'polarpay',
      riskLevel: 'high',
      source: 'phishunt',
      matchKind: 'typo',
      period: '7d',
      assessment: 'unclear',
      day: null,
      scoreBand: null,
      tld: null,
      shared: null,
      pageFact: null,
    });
  });

  it('reads a known page fact, and drops one it does not know', () => {
    expect(parseCandidateFilter({ pageFact: 'instant_redirect' }).pageFact).toBe(
      'instant_redirect',
    );
    expect(parseCandidateFilter({ pageFact: 'javascript:alert(1)' }).pageFact).toBeNull();
    const filter = { ...DEFAULT_FILTER, pageFact: 'default_page' } as const;
    expect(toQueryParams(filter)['pageFact']).toBe('default_page');
    expect(isFilterActive(filter)).toBe(true);
  });

  it('reads the filters a chart link sets: a first-seen day, a score band and an ending', () => {
    const filter = parseCandidateFilter({ day: '2026-12-03', score: '0.80-0.85', tld: 'COM' });
    expect(filter.day).toBe('2026-12-03');
    expect(filter.scoreBand).toEqual({ start: 0.8, end: 0.85 });
    expect(filter.tld).toBe('com');
    expect(toQueryParams(filter)).toMatchObject({
      day: '2026-12-03',
      score: '0.80-0.85',
      tld: 'com',
    });
    expect(isFilterActive(filter)).toBe(true);
  });

  it('drops a malformed day, score band or ending', () => {
    const filter = parseCandidateFilter({
      day: '2026-02-30',
      score: '0.85-0.80',
      tld: 'example.com',
    });
    expect(filter.day).toBeNull();
    expect(filter.scoreBand).toBeNull();
    expect(filter.tld).toBeNull();
  });

  it('hides the probably legitimate unless the address asks for an assessment choice', () => {
    expect(parseCandidateFilter({}).assessment).toBe('all_but_probably_legitimate');
    for (const choice of ASSESSMENT_CHOICES) {
      expect(parseCandidateFilter({ assessment: choice }).assessment).toBe(choice);
    }
  });

  it('drops values it does not know', () => {
    expect(
      parseCandidateFilter({
        level: 'confirmed',
        source: 'x',
        matchKind: 'y',
        period: '1y',
        brand: '../etc',
        assessment: 'confirmed',
      }),
    ).toEqual(DEFAULT_FILTER);
  });

  it('round-trips through query parameters, leaving defaults out', () => {
    expect(toQueryParams(DEFAULT_FILTER)).toEqual({
      search: null,
      brand: null,
      level: null,
      source: null,
      matchKind: null,
      period: null,
      assessment: null,
      day: null,
      score: null,
      tld: null,
      shared: null,
      sharedWith: null,
      pageFact: null,
    });
    expect(isFilterActive(DEFAULT_FILTER)).toBe(false);
    expect(isFilterActive({ ...DEFAULT_FILTER, riskLevel: 'low' })).toBe(true);
  });

  it('writes only enum values for a chosen assessment, and counts it as a filter', () => {
    const everything = { ...DEFAULT_FILTER, assessment: 'all' } as const;
    expect(toQueryParams(everything)['assessment']).toBe('all');
    expect(parseCandidateFilter({ assessment: 'all' })).toEqual(everything);
    expect(isFilterActive(everything)).toBe(true);
    expect(toQueryParams({ ...DEFAULT_FILTER, assessment: 'phishing_signs' })['assessment']).toBe(
      'phishing_signs',
    );
  });

  it('labels every assessment choice, the default first', () => {
    expect(ASSESSMENT_CHOICES.map((choice) => ASSESSMENT_CHOICE_LABELS[choice])).toEqual([
      'All but probably legitimate',
      'Signs of phishing',
      'Unclear',
      'Probably legitimate',
      'All assessments',
    ]);
  });
});

describe('shared evidence filter', () => {
  it('reads a known fact and a candidate id, and nothing else', () => {
    expect(parseCandidateFilter({ shared: 'asn', sharedWith: '0123456789ab' }).shared).toEqual({
      fact: 'asn',
      candidateId: '0123456789ab',
    });
    expect(parseCandidateFilter({ shared: 'asn' }).shared).toBeNull();
    expect(parseCandidateFilter({ shared: 'ip', sharedWith: '0123456789ab' }).shared).toBeNull();
    expect(
      parseCandidateFilter({ shared: 'page_title', sharedWith: 'polarpay[.]test' }).shared,
    ).toBeNull();
  });

  it('links to every candidate that shares the fact, whatever its assessment', () => {
    const shared = { fact: 'registrar', candidateId: '0123456789ab' } as const;
    const queryParams = toSharedQueryParams(shared);
    expect(queryParams).toEqual({
      shared: 'registrar',
      sharedWith: '0123456789ab',
      assessment: 'all',
    });
    const filter = parseCandidateFilter(queryParams);
    expect(filter).toEqual({ ...DEFAULT_FILTER, assessment: 'all', shared });
    expect(isFilterActive(filter)).toBe(true);
    expect(toQueryParams(filter)).toMatchObject({
      shared: 'registrar',
      sharedWith: '0123456789ab',
    });
  });

  it('keeps only the other candidates on the same network', () => {
    const onNetwork = (candidateId: string, asn: number): ReturnType<typeof buildCandidateRecord> =>
      buildCandidateRecord({
        candidate_id: candidateId,
        hosting: { asn, asn_name: null, country: null },
      });
    const sharing = [
      onNetwork('00000000000a', 64500),
      onNetwork('00000000000b', 64500),
      onNetwork('00000000000c', 64501),
    ];
    const filter = {
      ...DEFAULT_FILTER,
      assessment: 'all',
      shared: { fact: 'asn', candidateId: '00000000000a' },
    } as const;
    expect(idsOf(filterCandidates(sharing, filter, NOW))).toEqual(['00000000000b']);
    const unknownReference = {
      ...filter,
      shared: { fact: 'asn', candidateId: '0000000000ff' },
    } as const;
    expect(filterCandidates(sharing, unknownReference, NOW)).toEqual([]);
  });
});

describe('filterCandidates', () => {
  it('keeps everything but the probably legitimate by default', () => {
    expect(idsOf(filterCandidates(candidates, DEFAULT_FILTER, NOW))).toEqual([
      '000000000001',
      '000000000002',
      '000000000003',
    ]);
  });

  it('keeps everything when every assessment is chosen', () => {
    expect(
      filterCandidates(candidates, { ...DEFAULT_FILTER, assessment: 'all' }, NOW),
    ).toHaveLength(5);
  });

  it('keeps one assessment outcome when it is chosen', () => {
    expect(
      idsOf(filterCandidates(candidates, { ...DEFAULT_FILTER, assessment: 'phishing_signs' }, NOW)),
    ).toEqual(['000000000001']);
    expect(
      idsOf(filterCandidates(candidates, { ...DEFAULT_FILTER, assessment: 'unclear' }, NOW)),
    ).toEqual(['000000000002', '000000000003']);
    expect(
      idsOf(
        filterCandidates(candidates, { ...DEFAULT_FILTER, assessment: 'probably_legitimate' }, NOW),
      ),
    ).toEqual(['000000000004', '000000000005']);
  });

  it('filters by level, brand, source and match kind', () => {
    expect(
      idsOf(filterCandidates(candidates, { ...DEFAULT_FILTER, riskLevel: 'high' }, NOW)),
    ).toEqual(['000000000001']);
    expect(
      idsOf(filterCandidates(candidates, { ...DEFAULT_FILTER, brandId: 'cedar-wallet' }, NOW)),
    ).toEqual(['000000000003']);
    expect(
      idsOf(filterCandidates(candidates, { ...DEFAULT_FILTER, source: 'phishunt' }, NOW)),
    ).toEqual(['000000000002']);
    expect(
      idsOf(filterCandidates(candidates, { ...DEFAULT_FILTER, matchKind: 'typo' }, NOW)),
    ).toEqual(['000000000002']);
  });

  it('filters by one fact about the captured page, leaving out names never captured', () => {
    const page = {
      title: null,
      has_login_form: null,
      destination: null,
      form_targets: [],
      code: null,
      brand_match: null,
      screenshot: null,
      captured_at: null,
      urlscan_result_url: null,
    };
    const withPages = [
      buildCandidateRecord({
        candidate_id: '0000000000a1',
        page: {
          ...page,
          destination: { kind: 'brand_site', display_host: 'www[.]polarpay[.]test' },
          redirects: [
            {
              kind: 'brand_site',
              display_host: 'www[.]polarpay[.]test',
              method: 'http',
              http_status: 301,
            },
          ],
        },
      }),
      buildCandidateRecord({
        candidate_id: '0000000000a2',
        page: {
          ...page,
          destination: { kind: 'brand_site', display_host: 'www[.]polarpay[.]test' },
          redirects: [
            {
              kind: 'brand_site',
              display_host: 'www[.]polarpay[.]test',
              method: 'page',
              http_status: null,
            },
          ],
        },
      }),
      buildCandidateRecord({
        candidate_id: '0000000000a3',
        page: {
          ...page,
          default_page: { kind: 'parked', product_name: 'Sedo' },
          site_builders: [{ builder: 'wix', kind: 'site_builder', clue: 'address' }],
        },
      }),
      buildCandidateRecord({
        candidate_id: '0000000000a4',
        page: {
          ...page,
          site_builders: [{ builder: 'lovable', kind: 'app_builder', clue: 'page_code' }],
        },
      }),
      buildCandidateRecord({ candidate_id: '0000000000a5', page: null }),
    ];
    const keep = (pageFact: PageFactChoice): string[] =>
      idsOf(filterCandidates(withPages, { ...DEFAULT_FILTER, pageFact }, NOW));

    expect(keep('instant_redirect')).toEqual(['0000000000a1']);
    expect(keep('brand_site')).toEqual(['0000000000a1', '0000000000a2']);
    expect(keep('default_page')).toEqual(['0000000000a3']);
    expect(keep('app_builder')).toEqual(['0000000000a4']);
    expect(keep('site_builder')).toEqual(['0000000000a3']);
  });

  it('labels every page fact', () => {
    expect(PAGE_FACT_CHOICES.map((choice) => PAGE_FACT_CHOICE_LABELS[choice])).toEqual([
      'Instant redirect to the brand',
      'Ended on the brand’s site',
      'Default page',
      'Made with an AI app builder',
      'Made with a site builder or template',
    ]);
  });

  it('filters by when the name was first seen', () => {
    expect(idsOf(filterCandidates(candidates, { ...DEFAULT_FILTER, period: '24h' }, NOW))).toEqual([
      '000000000001',
    ]);
    expect(idsOf(filterCandidates(candidates, { ...DEFAULT_FILTER, period: '30d' }, NOW))).toEqual([
      '000000000001',
      '000000000002',
    ]);
  });

  it('filters by first-seen day, score band and ending', () => {
    const everything = { ...DEFAULT_FILTER, assessment: 'all' } as const;
    expect(idsOf(filterCandidates(candidates, { ...everything, day: '2026-12-08' }, NOW))).toEqual([
      '000000000004',
    ]);
    const scored = candidates.map((candidate, index) => ({
      ...candidate,
      risk_score: [0.8, 0.85, 0.849, 1, 0.95][index] ?? 0,
    }));
    expect(
      idsOf(filterCandidates(scored, { ...everything, scoreBand: { start: 0.8, end: 0.85 } }, NOW)),
    ).toEqual(['000000000001', '000000000003']);
    expect(
      idsOf(filterCandidates(scored, { ...everything, scoreBand: { start: 0.95, end: 1 } }, NOW)),
    ).toEqual(['000000000004', '000000000005']);
    expect(idsOf(filterCandidates(candidates, { ...everything, tld: 'test' }, NOW))).toEqual([
      '000000000002',
    ]);
  });

  it('finds names whether the search is defanged or not', () => {
    expect(normalizeSearch(' Lumenbank-Secure[.]Test ')).toBe('lumenbank-secure.test');
    expect(
      idsOf(
        filterCandidates(candidates, { ...DEFAULT_FILTER, search: 'lumenbank-secure.test' }, NOW),
      ),
    ).toEqual(['000000000002']);
    expect(
      idsOf(filterCandidates(candidates, { ...DEFAULT_FILTER, search: 'cedar Wallet' }, NOW)),
    ).toEqual(['000000000003']);
  });
});

describe('countHiddenAsLegitimate', () => {
  it('counts the probably legitimate that pass the other filters', () => {
    expect(countHiddenAsLegitimate(candidates, DEFAULT_FILTER, NOW)).toBe(2);
    expect(countHiddenAsLegitimate(candidates, { ...DEFAULT_FILTER, riskLevel: 'high' }, NOW)).toBe(
      1,
    );
    expect(countHiddenAsLegitimate(candidates, { ...DEFAULT_FILTER, period: '24h' }, NOW)).toBe(1);
    expect(countHiddenAsLegitimate(candidates, { ...DEFAULT_FILTER, riskLevel: 'low' }, NOW)).toBe(
      0,
    );
  });

  it('counts a registrable domain name once, and not while one of its host names still shows', () => {
    const host = (
      candidateId: string,
      registrable: string,
      outcome: 'unclear' | 'probably_legitimate',
    ): CandidateRecord =>
      buildCandidateRecord({
        candidate_id: candidateId,
        registrable_domain_name: registrable,
        assessment: buildAssessment(outcome),
      });
    const grouped = [
      host('00000000000a', 'polarpay-help[.]example', 'probably_legitimate'),
      host('00000000000b', 'polarpay-help[.]example', 'probably_legitimate'),
      host('00000000000c', 'lumen-secure[.]test', 'probably_legitimate'),
      host('00000000000d', 'lumen-secure[.]test', 'unclear'),
    ];

    expect(countHiddenAsLegitimate(grouped, DEFAULT_FILTER, NOW)).toBe(1);
  });

  it('hides nothing once another assessment choice is made', () => {
    for (const assessment of ['all', 'phishing_signs', 'unclear', 'probably_legitimate'] as const) {
      expect(countHiddenAsLegitimate(candidates, { ...DEFAULT_FILTER, assessment }, NOW)).toBe(0);
    }
  });
});

describe('describeLinkedFilters', () => {
  it('names each filter a chart link set, and nothing for the default', () => {
    expect(describeLinkedFilters(DEFAULT_FILTER)).toEqual([]);
    expect(
      describeLinkedFilters({
        ...DEFAULT_FILTER,
        day: '2026-12-03',
        scoreBand: { start: 0.8, end: 0.85 },
        tld: 'com',
      }),
    ).toEqual([
      { key: 'day', label: 'First seen Dec 3' },
      { key: 'scoreBand', label: 'Score 0.80–0.85' },
      { key: 'tld', label: 'Ending .com' },
    ]);
  });
});

describe('describeHiddenLegitimate', () => {
  it('says how many look legitimate, in the singular for one', () => {
    expect(describeHiddenLegitimate(0)).toBeNull();
    expect(describeHiddenLegitimate(1)).toEqual({
      message: '1 that looks legitimate is hidden',
      actionLabel: 'Show it',
    });
    expect(describeHiddenLegitimate(1200)).toEqual({
      message: '1,200 that look legitimate are hidden',
      actionLabel: 'Show them',
    });
  });
});
