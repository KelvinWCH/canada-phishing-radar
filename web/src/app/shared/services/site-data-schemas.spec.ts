import type {
  CandidateRecord,
  RegulatorWarningRecord,
  SiteManifest,
} from '../models/site-data.models';
import {
  buildAssessment,
  buildCandidateDetailRecord,
  buildCandidateRecord,
  buildCombinedScoreRecord,
  buildNameVariant,
  buildResemblanceMap,
  buildScoreBreakdown,
  buildVisualCheck,
} from '../testing/candidate-records';
import { buildCombinedScoreFile } from '../testing/combined-score-files';
import { buildModelInsightsFile, buildOverviewFile } from '../testing/model-page-files';
import {
  candidateDetailsFileSchema,
  candidatesFileSchema,
  combinedScoreFileSchema,
  modelInsightsFileSchema,
  overviewFileSchema,
  regulatorWarningsFileSchema,
  siteManifestSchema,
} from './site-data-schemas';

const PAGE = {
  title: 'Sign in',
  has_login_form: true,
  destination: null,
  form_targets: [],
  code: null,
  brand_match: null,
  screenshot: 'screenshots/0000000000000001.png',
  captured_at: '2026-12-08T13:00:00Z',
  urlscan_result_url: 'https://urlscan.io/result/00000000-0000-4000-8000-000000000001/',
};

function candidatesFile(candidate: CandidateRecord): unknown {
  return { generated_at: '2026-12-09T05:00:00Z', candidates: [candidate] };
}

function isValidDetail(detail: unknown): boolean {
  return candidateDetailsFileSchema.safeParse({
    generated_at: '2026-12-09T05:00:00Z',
    candidates: [detail],
  }).success;
}

describe('site data schemas', () => {
  it('accepts a valid candidates file', () => {
    expect(
      candidatesFileSchema.safeParse(candidatesFile(buildCandidateRecord({ page: PAGE }))).success,
    ).toBe(true);
  });

  it('rejects a urlscan link that is not an https urlscan.io result', () => {
    for (const url of [
      'javascript:alert(1)',
      'http://urlscan.io/result/x/',
      'https://evil.example/result/x/',
      'https://urlscan.io/search/#page.domain:polarpay.test',
      'https://urlscan.io/result/00000000-0000-4000-8000-000000000001/../../x',
    ]) {
      const candidate = buildCandidateRecord({ page: { ...PAGE, urlscan_result_url: url } });
      expect(candidatesFileSchema.safeParse(candidatesFile(candidate)).success).toBe(false);
    }
  });

  it('reads a WebP screenshot, as the public copy carries it', () => {
    const candidate = buildCandidateRecord({
      page: { ...PAGE, screenshot: 'screenshots/0000000000000001.webp' },
    });

    expect(candidatesFileSchema.safeParse(candidatesFile(candidate)).success).toBe(true);
  });

  it('rejects screenshot paths outside our screenshots folder', () => {
    for (const screenshot of [
      'screenshots/../manifest.json',
      '/screenshots/a.png',
      'https://example.org/a.png',
      'screenshots/a.svg',
      'screenshots/a.webp.html',
    ]) {
      const candidate = buildCandidateRecord({ page: { ...PAGE, screenshot } });
      expect(candidatesFileSchema.safeParse(candidatesFile(candidate)).success).toBe(false);
    }
  });

  it('reads a page with its default page, site builders and redirects, and one from before them', () => {
    const page = {
      ...PAGE,
      default_page: { kind: 'server_default', product_name: 'nginx' },
      site_builders: [{ builder: 'lovable', kind: 'app_builder', clue: 'page_code' }],
      redirects: [
        {
          kind: 'own_site',
          display_host: 'www[.]polarpay-login[.]test',
          method: 'http',
          http_status: 301,
        },
        {
          kind: 'brand_site',
          display_host: 'www[.]polarpay[.]test',
          method: 'page',
          http_status: null,
        },
      ],
    };
    const parse = (candidatePage: unknown): boolean =>
      candidatesFileSchema.safeParse({
        generated_at: '2026-12-09T05:00:00Z',
        candidates: [{ ...buildCandidateRecord(), page: candidatePage }],
      }).success;

    expect(parse(page)).toBe(true);
    expect(parse(PAGE)).toBe(true);
    expect(parse({ ...PAGE, default_page: null, site_builders: [], redirects: null })).toBe(true);
    expect(
      parse({
        ...PAGE,
        default_page: { kind: 'parked', product_name: 'ParkLogic', from_screenshot: true },
      }),
    ).toBe(true);
  });

  it('rejects a redirect whose status doesn’t fit who made it, and builders it doesn’t know', () => {
    const parse = (candidatePage: unknown): boolean =>
      candidatesFileSchema.safeParse({
        generated_at: '2026-12-09T05:00:00Z',
        candidates: [{ ...buildCandidateRecord(), page: candidatePage }],
      }).success;
    const step = { kind: 'brand_site', display_host: 'www[.]polarpay[.]test' };

    expect(parse({ ...PAGE, redirects: [{ ...step, method: 'http', http_status: null }] })).toBe(
      false,
    );
    expect(parse({ ...PAGE, redirects: [{ ...step, method: 'page', http_status: 302 }] })).toBe(
      false,
    );
    expect(parse({ ...PAGE, redirects: [{ ...step, method: 'http', http_status: 200 }] })).toBe(
      false,
    );
    expect(
      parse({
        ...PAGE,
        site_builders: [{ builder: 'dreamweaver', kind: 'site_builder', clue: 'title' }],
      }),
    ).toBe(false);
    expect(parse({ ...PAGE, default_page: { kind: 'gone', product_name: null } })).toBe(false);
  });

  it('rejects candidate ids that are not 12 hex characters', () => {
    const candidate = buildCandidateRecord({ candidate_id: 'polarpay.example' });
    expect(candidatesFileSchema.safeParse(candidatesFile(candidate)).success).toBe(false);
  });

  it('rejects fields the contract does not define', () => {
    const candidate = { ...buildCandidateRecord(), surprise: true };
    expect(
      candidatesFileSchema.safeParse({
        generated_at: '2026-12-09T05:00:00Z',
        candidates: [candidate],
      }).success,
    ).toBe(false);
  });

  it('accepts every assessment outcome and rejects outcomes and reasons it does not know', () => {
    for (const outcome of ['phishing_signs', 'probably_legitimate', 'unclear'] as const) {
      const candidate = buildCandidateRecord({ assessment: buildAssessment(outcome) });
      expect(candidatesFileSchema.safeParse(candidatesFile(candidate)).success).toBe(true);
    }
    for (const assessment of [
      { outcome: 'confirmed', reasons: [] },
      {
        outcome: 'unclear',
        reasons: [{ kind: 'gut_feeling', points_to: 'unclear', detail: 'Looks off' }],
      },
      {
        outcome: 'unclear',
        reasons: [{ kind: 'not_captured', points_to: 'unclear', detail: 'x', link: 'x' }],
      },
      { outcome: 'unclear' },
    ]) {
      const candidate = { ...buildCandidateRecord(), assessment };
      expect(
        candidatesFileSchema.safeParse({
          generated_at: '2026-12-09T05:00:00Z',
          candidates: [candidate],
        }).success,
      ).toBe(false);
    }
  });

  it('accepts candidate details with and without a score breakdown', () => {
    expect(isValidDetail(buildCandidateDetailRecord())).toBe(true);
    expect(
      isValidDetail(buildCandidateDetailRecord({ score_breakdown: null, name_variants: null })),
    ).toBe(true);
    expect(isValidDetail(buildCandidateDetailRecord({ name_variants: [], timeline: [] }))).toBe(
      true,
    );
  });

  it('rejects scales, edits and timeline events it does not know', () => {
    const detail = buildCandidateDetailRecord();
    expect(
      isValidDetail({
        ...detail,
        score_breakdown: { ...buildScoreBreakdown(), scale: 'probability' },
      }),
    ).toBe(false);
    expect(
      isValidDetail({ ...detail, name_variants: [{ ...buildNameVariant(), edit_kind: 'swap' }] }),
    ).toBe(false);
    expect(
      isValidDetail({ ...detail, timeline: [{ ...detail.timeline[0], kind: 'confirmed' }] }),
    ).toBe(false);
  });

  it('rejects more name variants than kinds of edit, and scores outside 0 to 1', () => {
    const detail = buildCandidateDetailRecord();
    expect(
      isValidDetail({
        ...detail,
        name_variants: Array.from({ length: 6 }, () => buildNameVariant()),
      }),
    ).toBe(false);
    expect(
      isValidDetail({ ...detail, name_variants: [buildNameVariant({ risk_score: 1.2 })] }),
    ).toBe(false);
    expect(
      isValidDetail({
        ...detail,
        score_breakdown: buildScoreBreakdown({ uncalibrated_score: -0.1 }),
      }),
    ).toBe(false);
  });

  it('rejects negative name spans and detail for an id that is not 12 hex characters', () => {
    const breakdown = buildScoreBreakdown();
    const contribution = { ...breakdown.contributions[0], spans: [{ start: -1, end: 4 }] };
    expect(
      isValidDetail({
        ...buildCandidateDetailRecord(),
        score_breakdown: { ...breakdown, contributions: [contribution] },
      }),
    ).toBe(false);
    expect(isValidDetail(buildCandidateDetailRecord({ candidate_id: 'polarpay.example' }))).toBe(
      false,
    );
  });

  it('accepts a visual check with or without its map, ordinary pages and reference pages', () => {
    const check = buildVisualCheck();
    for (const visualCheck of [
      check,
      { ...check, resemblance_map: null, unbranded_similarity: null },
      {
        ...check,
        brands: check.brands.map((brand) => ({ ...brand, reference_page: null })),
        required_similarity: 1.06,
      },
      {
        ...check,
        thresholds: { ...check.thresholds, min_default_page_similarity: 0.86 },
        default_page: {
          kind: 'parked' as const,
          product_name: 'ParkLogic',
          similarity: 0.95,
          is_match: true,
        },
      },
      {
        ...check,
        thresholds: { ...check.thresholds, min_default_page_similarity: null },
        default_page: null,
      },
    ]) {
      expect(isValidDetail(buildCandidateDetailRecord({ visual_check: visualCheck }))).toBe(true);
    }
  });

  it('rejects a visual check without brands, with too many, or with a similarity out of range', () => {
    const check = buildVisualCheck();
    const sixBrands = Array.from({ length: 6 }, (_, index) => ({
      brand_id: `brand-${index.toString()}`,
      similarity: 0.5,
      reference_page: null,
    }));
    for (const visualCheck of [
      { ...check, brands: [] },
      { ...check, brands: sixBrands },
      { ...check, unbranded_similarity: 1.2 },
      { ...check, required_similarity: 3.5 },
      { ...check, thresholds: { ...check.thresholds, min_margin_over_next_brand: -0.1 } },
      { ...check, thresholds: { ...check.thresholds, min_default_page_similarity: 1.5 } },
      { ...check, other_brand_count: -1 },
      {
        ...check,
        default_page: {
          kind: 'parked' as const,
          product_name: null,
          similarity: 1.2,
          is_match: false,
        },
      },
    ]) {
      expect(isValidDetail(buildCandidateDetailRecord({ visual_check: visualCheck }))).toBe(false);
    }
    for (const defaultPage of [
      { kind: 'billboard', product_name: null, similarity: 0.9, is_match: false },
      { kind: 'parked', product_name: null, similarity: 0.9 },
    ]) {
      expect(
        isValidDetail({
          ...buildCandidateDetailRecord(),
          visual_check: { ...check, default_page: defaultPage },
        }),
      ).toBe(false);
    }
  });

  it('links a reference page only to a urlscan.io result', () => {
    const check = buildVisualCheck();
    const brands = check.brands.map((brand) => ({
      ...brand,
      reference_page: { shows: 'Sign-in page', urlscan_result_url: 'https://example.com/scan' },
    }));
    expect(isValidDetail(buildCandidateDetailRecord({ visual_check: { ...check, brands } }))).toBe(
      false,
    );
  });

  it('rejects a resemblance map without one drop per part of its grid', () => {
    for (const resemblanceMap of [
      buildResemblanceMap({ similarity_drops: [0.01, 0.02] }),
      buildResemblanceMap({ column_count: 0, similarity_drops: [] }),
      buildResemblanceMap({ column_count: 33, row_count: 1 }),
      buildResemblanceMap({ similarity_drops: Array.from({ length: 40 }, () => 2.5) }),
    ]) {
      const visualCheck = buildVisualCheck({ resemblance_map: resemblanceMap });
      expect(isValidDetail(buildCandidateDetailRecord({ visual_check: visualCheck }))).toBe(false);
    }
  });

  it('accepts candidates with, without and with a null combined score and registrable name', () => {
    const withBoth = buildCandidateRecord({
      combined_score: buildCombinedScoreRecord(),
      registrable_domain_name: 'polarpay-login[.]example',
    });
    const withNulls = buildCandidateRecord({ combined_score: null, registrable_domain_name: null });
    for (const candidate of [withBoth, withNulls, buildCandidateRecord()]) {
      expect(candidatesFileSchema.safeParse(candidatesFile(candidate)).success).toBe(true);
    }
  });

  it('rejects a combined score with a signal it does not know or a push out of range', () => {
    const signal = buildCombinedScoreRecord().signals[0];
    const isValid = (signals: unknown[]): boolean =>
      candidatesFileSchema.safeParse(
        candidatesFile({
          ...buildCandidateRecord(),
          combined_score: { ...buildCombinedScoreRecord(), signals },
        } as CandidateRecord),
      ).success;

    expect(isValid([signal])).toBe(true);
    expect(isValid([{ ...signal, kind: 'looks_scary' }])).toBe(false);
    expect(isValid([{ ...signal, push: 11 }])).toBe(false);
    expect(isValid([{ ...signal, weight: 1 }])).toBe(false);
    expect(isValid(Array.from({ length: 17 }, () => signal))).toBe(false);
  });

  it('accepts an overview with and without counts by registrable domain name', () => {
    const overview = buildOverviewFile();
    const counted = {
      ...overview,
      totals: {
        ...overview.totals,
        by_registrable_domain_name: { registrable_domain_names: 20, high: 2, medium: 5, low: 13 },
      },
    };
    expect(overviewFileSchema.safeParse(overview).success).toBe(true);
    expect(overviewFileSchema.safeParse(counted).success).toBe(true);
    expect(
      overviewFileSchema.safeParse({
        ...counted,
        totals: { ...counted.totals, by_registrable_domain_name: { high: 2 } },
      }).success,
    ).toBe(false);
  });

  it('accepts a combined score file with every signal kind, and no fewer', () => {
    const file = buildCombinedScoreFile();
    expect(combinedScoreFileSchema.safeParse(file).success).toBe(true);
    expect(
      combinedScoreFileSchema.safeParse({ ...file, signals: file.signals.slice(1) }).success,
    ).toBe(false);
    expect(combinedScoreFileSchema.safeParse({ ...file, name_log_odds_limit: 0 }).success).toBe(
      false,
    );
    expect(
      combinedScoreFileSchema.safeParse({ ...file, thresholds: { high: 1.2, medium: 0.01 } })
        .success,
    ).toBe(false);
  });

  it('accepts model insights whose lists have the contract lengths', () => {
    expect(modelInsightsFileSchema.safeParse(buildModelInsightsFile()).success).toBe(true);
  });

  it('rejects model insights with a short histogram, a missing threshold or a long sample', () => {
    const insights = buildModelInsightsFile();
    const testSplit = insights.test_split;
    const sampled = testSplit.threshold_sample[0];
    const variants: unknown[] = [
      { ...insights, live: { ...insights.live, histogram: insights.live.histogram.slice(1) } },
      {
        ...insights,
        test_split: { ...testSplit, counts_by_threshold: testSplit.counts_by_threshold.slice(1) },
      },
      {
        ...insights,
        test_split: { ...testSplit, threshold_sample: Array.from({ length: 401 }, () => sampled) },
      },
      {
        ...insights,
        live: { ...insights.live, without_subdomains: insights.live.without_subdomains.slice(1) },
      },
    ];
    for (const variant of variants) {
      expect(modelInsightsFileSchema.safeParse(variant).success).toBe(false);
    }
  });

  it('rejects segment kinds it does not know and fields the contract does not define', () => {
    const insights = buildModelInsightsFile();
    const testSplit = insights.test_split;
    const segment = testSplit.segments[0];
    expect(
      modelInsightsFileSchema.safeParse({
        ...insights,
        test_split: { ...testSplit, segments: [{ ...segment, kind: 'registrar' }] },
      }).success,
    ).toBe(false);
    expect(
      modelInsightsFileSchema.safeParse({
        ...insights,
        test_split: { ...testSplit, verdict: 'confirmed' },
      }).success,
    ).toBe(false);
  });

  it('rejects timestamps without a UTC designator', () => {
    const candidate = buildCandidateRecord({ first_seen_at: '2026-12-09 05:00' });
    expect(candidatesFileSchema.safeParse(candidatesFile(candidate)).success).toBe(false);
  });

  it('accepts a manifest and rejects other schema versions', () => {
    const manifest: SiteManifest = {
      schema_version: 1,
      generated_at: '2026-12-09T05:00:00Z',
      dataset_kind: 'synthetic-demo',
      pipeline_version: '0.1.0',
      model_version: 'risk-model-demo',
      files: ['overview.json'],
      sources: [
        {
          id: 'phishunt',
          name: 'Phishunt',
          url: 'https://phishunt.io/',
          license: 'CC0',
          last_fetched_at: null,
          last_status: 'never',
          item_count: 0,
        },
      ],
    };
    expect(siteManifestSchema.safeParse(manifest).success).toBe(true);
    expect(siteManifestSchema.safeParse({ ...manifest, schema_version: 2 }).success).toBe(false);
    expect(
      siteManifestSchema.safeParse({
        ...manifest,
        sources: [{ ...manifest.sources[0], url: 'javascript:alert(1)' }],
      }).success,
    ).toBe(false);
  });

  it('accepts a regulator warning without a link, and only https links', () => {
    const warning: RegulatorWarningRecord = {
      warning_id: '0123456789ab',
      regulator: 'OSC',
      kind: 'investor_warning',
      title: 'Polar Pay Invest',
      published_on: '2026-12-08',
      url: null,
      named_domain_names: ['polarpay-invest[.]test'],
      candidate_ids: [],
    };
    const warningsFile = (url: string | null): unknown => ({
      generated_at: '2026-12-09T05:00:00Z',
      warnings: [{ ...warning, url }],
    });

    expect(regulatorWarningsFileSchema.safeParse(warningsFile(null)).success).toBe(true);
    expect(
      regulatorWarningsFileSchema.safeParse(warningsFile('https://www.osc.ca/en/x')).success,
    ).toBe(true);
    expect(
      regulatorWarningsFileSchema.safeParse(warningsFile('hxxps://polarpay-invest[.]test/'))
        .success,
    ).toBe(false);
  });
});
