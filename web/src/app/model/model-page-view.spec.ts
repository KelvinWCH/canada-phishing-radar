import type { BrandRecord, CandidateRecord, PageFacts } from '../shared/models/site-data.models';
import { formatDate } from '../shared/formats/time-format';
import {
  buildCandidateRecord,
  buildCombinedScoreRecord,
} from '../shared/testing/candidate-records';
import { buildCombinedScoreFile } from '../shared/testing/combined-score-files';
import { buildModelFile, buildOverviewFile } from '../shared/testing/model-page-files';
import {
  buildAccuracyFigures,
  buildFeatures,
  buildImageModel,
  buildModelMeta,
  buildScoreSteps,
  buildWorkedExample,
} from './model-page-view';

const PAGE: PageFacts = {
  brand_match: null,
  captured_at: '2026-12-08T13:00:00Z',
  has_login_form: true,
  destination: null,
  form_targets: [],
  code: null,
  screenshot: 'screenshots/0123456789abcdef.png',
  title: 'Sign in',
  urlscan_result_url: null,
};

function brand(brandId: string, displayName: string): BrandRecord {
  return {
    brand_id: brandId,
    display_name: displayName,
    candidates: 1,
    category: 'bank',
    daily: [],
    high: 0,
    last_seen_at: null,
    new_24h: 0,
    official_domain_names: [],
  };
}

function matched(candidateId: string, brandId: string, similarity: number): CandidateRecord {
  return buildCandidateRecord({
    candidate_id: candidateId,
    display_domain_name: `${candidateId}[.]example`,
    page: { ...PAGE, brand_match: { brand_id: brandId, similarity } },
  });
}

const SIGNAL_KINDS = ['registered_within_a_week', 'shares_with_new_name'] as const;

function scored(
  candidateId: string,
  displayDomainName: string,
  nameScore: number,
  pushes: readonly number[],
  riskScore: number,
): CandidateRecord {
  return buildCandidateRecord({
    candidate_id: candidateId,
    display_domain_name: displayDomainName,
    risk_score: riskScore,
    risk_level: 'high',
    combined_score: buildCombinedScoreRecord({
      name_score: nameScore,
      name_level: 'low',
      start_log_odds: Math.log(nameScore / (1 - nameScore)),
      signals: pushes.map((push, index) => ({
        kind: push < 0 ? 'long_registered' : (SIGNAL_KINDS[index] ?? 'reported_by_feed'),
        push,
        detail: 'A fact',
      })),
    }),
  });
}

describe('model page view', () => {
  it('names the version, the trees, the features and the training day', () => {
    const model = buildModelFile();

    expect(buildModelMeta(model)).toEqual([
      'risk-model-test',
      'LightGBM, 300 trees',
      '19 features',
      `Trained ${formatDate(model.trained_at)}`,
    ]);
  });

  it('lists the levels and their counts, and says adjustments are fixed steps', () => {
    const steps = buildScoreSteps({
      model: buildModelFile(),
      overview: buildOverviewFile(),
      combinedScore: buildCombinedScoreFile(),
      isScoreCombined: true,
    });

    expect(steps.levels).toEqual([
      { level: 'high', rangeText: '0.38 and up', meaning: 'likely phishing', countText: '3' },
      {
        level: 'medium',
        rangeText: '0.01 to 0.38',
        meaning: 'not proven either way',
        countText: '7',
      },
      {
        level: 'low',
        rangeText: 'Below 0.01',
        meaning: 'the checks point away from phishing',
        countText: '22',
      },
    ]);
    expect(steps.unavailableText).toBeNull();
    expect(steps.factsText).toContain('a fixed step, set by hand. Steps add in log-odds');
  });

  it('makes up a sum from a 0.50 name and a fresh registration, whose rounded numbers add up', () => {
    const steps = buildScoreSteps({
      model: buildModelFile(),
      overview: buildOverviewFile(),
      combinedScore: buildCombinedScoreFile({
        signals: [
          { kind: 'reported_by_feed', push: 3, candidates: 4 },
          { kind: 'registered_within_a_week', push: 2.5, candidates: 5 },
          { kind: 'brand_protection_registrar', push: -7, candidates: 1 },
        ],
      }),
      isScoreCombined: true,
    });

    expect(steps.example).toMatchObject({
      candidateId: null,
      displayDomainName: null,
      nameScoreText: '0.50',
      nameLogOddsText: '0.00',
      nameReasons: [],
      adjustments: [
        {
          kind: 'registered_within_a_week',
          label: 'Registered within a week',
          direction: 'raises',
          changeText: '0.42',
          fromText: '0.50',
          toText: '0.92',
          pushText: '+2.50',
        },
      ],
      scoreText: '0.92',
      scoreLogOddsText: '2.50',
      level: 'high',
      nameScore: 0.5,
    });
    expect(steps.example?.score).toBeCloseTo(0.924, 3);
    expect(steps.cutOffs).toEqual({ high: 0.38, medium: 0.01 });
  });

  it('makes up the sum with the largest raise when there is no fresh registration', () => {
    const steps = buildScoreSteps({
      model: buildModelFile(),
      overview: buildOverviewFile(),
      combinedScore: buildCombinedScoreFile({
        signals: [
          { kind: 'shares_with_new_name', push: 1.5, candidates: 2 },
          { kind: 'reported_by_feed', push: 3, candidates: 4 },
        ],
      }),
      isScoreCombined: true,
    });

    expect(steps.example?.adjustments.map((adjustment) => adjustment.kind)).toEqual([
      'reported_by_feed',
    ]);
    expect(steps.example?.adjustments[0]?.changeText).toBe('0.45');
    expect(steps.example?.scoreText).toBe('0.95');
  });

  it('takes a real High name whose adjustments alone lifted it, as a sum that adds up', () => {
    const combinedScore = buildCombinedScoreFile();
    const candidates = [
      scored('aaaa00000001', 'secure-polarpay-acces[.]test', 0.1387, [2.5, 1.5], 0.8979),
      scored('aaaa00000002', 'www[.]secure-polarpay-acces[.]test', 0.1387, [2.5, 1.5], 0.8979),
      scored('aaaa00000003', 'one-fact-polarpay[.]test', 0.2, [3], 0.8176),
      scored('aaaa00000004', 'lowered-polarpay[.]test', 0.3, [2.5, -1], 0.75),
      scored('aaaa00000005', 'high-name-polarpay[.]test', 0.6, [2.5, 1.5], 0.9879),
      scored('aaaa00000006', 'held-polarpay[.]test', 0.05, [2.5, 1.5], 0.8808),
    ];

    const example = buildWorkedExample(candidates, combinedScore);

    expect(example).toMatchObject({
      candidateId: 'aaaa00000001',
      displayDomainName: 'secure-polarpay-acces[.]test',
      nameScoreText: '0.14',
      scoreText: '0.90',
      level: 'high',
    });
    expect(example?.adjustments.map((adjustment) => adjustment.changeText)).toEqual([
      '0.52',
      '0.24',
    ]);
    expect(example?.adjustments.map((adjustment) => adjustment.label)).toEqual([
      'Registered within a week',
      'Shares a server or record with a new name',
    ]);
    expect(example?.nameLogOddsText).toBe('−1.83');
    expect(example?.adjustments.map((adjustment) => adjustment.pushText)).toEqual([
      '+2.50',
      '+1.50',
    ]);
    expect(example?.scoreLogOddsText).toBe('2.17');
    expect(example?.nameReasons).toEqual([
      { label: 'Registered 2 days ago', direction: 'raises', contributionText: '+0.40' },
    ]);
  });

  it('takes no real name when none was lifted to High by raises alone', () => {
    const candidates = [
      scored('aaaa00000004', 'lowered-polarpay[.]test', 0.3, [2.5, -1], 0.75),
      scored('aaaa00000005', 'high-name-polarpay[.]test', 0.6, [2.5, 1.5], 0.9879),
      buildCandidateRecord({ candidate_id: 'aaaa00000007', combined_score: null }),
    ];

    expect(buildWorkedExample(candidates, buildCombinedScoreFile())).toBeNull();
  });

  it('keeps the levels without overview.json and says the counts are missing', () => {
    const steps = buildScoreSteps({
      model: buildModelFile(),
      overview: null,
      combinedScore: buildCombinedScoreFile(),
      isScoreCombined: true,
    });

    expect(steps.levels.map((row) => row.countText)).toEqual([null, null, null]);
    expect(steps.unavailableText).toBe('The latest counts are unavailable right now.');
  });

  it('shows no levels when the scores are combined but combined-score.json cannot be read', () => {
    const steps = buildScoreSteps({
      model: buildModelFile(),
      overview: buildOverviewFile(),
      combinedScore: null,
      isScoreCombined: true,
    });

    expect(steps.levels).toEqual([]);
    expect(steps.unavailableText).toBe('The adjustments and the cut-offs can’t be read right now.');
    expect(steps.example).toBeNull();
    expect(steps.cutOffs).toBeNull();
  });

  it('uses the model’s own cut-offs when no fact moves the score', () => {
    const steps = buildScoreSteps({
      model: buildModelFile(),
      overview: buildOverviewFile(),
      combinedScore: null,
      isScoreCombined: false,
    });

    expect(steps.factsText).toContain('No score adjustment moves it');
    expect(steps.levels.map((row) => row.rangeText)).toEqual([
      '0.80 and up',
      '0.50 to 0.80',
      'Below 0.50',
    ]);
    expect(steps.example).toBeNull();
    expect(steps.cutOffs).toEqual({ high: 0.8, medium: 0.5 });
  });

  it('writes how often the model is right in words', () => {
    const figures = buildAccuracyFigures(buildModelFile());

    expect(figures.map((figure) => [figure.key, figure.value])).toEqual([
      ['precision', '90%'],
      ['recall', '60%'],
      ['ranking', '95%'],
      ['training', '1,000'],
    ]);
    expect(figures[0]?.note).toBe('Precision at High, on 200 held-out names.');
    expect(figures[1]?.note).toBe('Recall at High. 80% reached Medium or High.');
    expect(figures[2]?.note).toBe('ROC AUC. A coin toss would score 50%.');
    expect(figures[3]?.note).toBe('Split 60 / 20 / 20 for training, tuning and testing.');
  });

  it('leaves out the cut-off figures when the model has no threshold checks', () => {
    const figures = buildAccuracyFigures(buildModelFile({ threshold_checks: [] }));

    expect(figures.map((figure) => figure.key)).toEqual(['ranking', 'training']);
  });

  it('gives each feature its plain words and its share of the weight', () => {
    const view = buildFeatures(
      buildModelFile({
        feature_importance: [
          { feature: 'name_length', label: 'Name length', mean_abs_contribution: 0.4 },
          { feature: 'free_hosting_suffix', label: 'Free hosting', mean_abs_contribution: 0.7 },
          { feature: 'punycode', label: 'Punycode', mean_abs_contribution: 0.003 },
          { feature: 'mixed_scripts', label: 'Mixed alphabets', mean_abs_contribution: 0 },
          { feature: 'unknown_feature', label: 'Something new', mean_abs_contribution: 0.1 },
        ],
      }),
    );

    expect(view.rows.map((row) => [row.key, row.shareText])).toEqual([
      ['free_hosting_suffix', '58%'],
      ['name_length', '33%'],
      ['unknown_feature', '8%'],
      ['punycode', 'under 1%'],
      ['mixed_scripts', 'none'],
    ]);
    expect(view.rows[0]?.barPercent).toBe(100);
    expect(view.rows[1]?.barPercent).toBeCloseTo(57.14, 2);
    expect(view.rows[0]?.group).toBe('Hosting');
    expect(view.rows[0]?.description).toContain('free hosting');
    expect(view.rows[2]?.group).toBeNull();
    expect(view.rows[2]?.description).toBeNull();
    expect(view.introText).toBe('The top 5 of 19 features, all read from the name alone.');
  });

  it('says all features show when the model lists every one', () => {
    const view = buildFeatures(buildModelFile({ feature_count: 2 }));

    expect(view.introText).toBe('All 2 features, read from the name alone.');
    expect(view.firstShownCount).toBe(2);
  });

  it('keeps every feature but shows the heaviest 8 until the table is expanded', () => {
    const view = buildFeatures(
      buildModelFile({
        feature_count: 19,
        feature_importance: Array.from({ length: 19 }, (_, index) => ({
          feature: `feature_${String(index)}`,
          label: `Feature ${String(index)}`,
          mean_abs_contribution: index + 1,
        })),
      }),
    );

    expect(view.rows).toHaveLength(19);
    expect(view.rows[0]?.key).toBe('feature_18');
    expect(view.rows[18]?.key).toBe('feature_0');
    expect(view.firstShownCount).toBe(8);
    expect(view.introText).toBe('All 19 features, read from the name alone.');
    expect(view.expandText).toBe('Show all 19 features');
    expect(view.collapseText).toBe('Show the top 8');
  });

  it('counts the captured pages that look like a brand, closest first', () => {
    const view = buildImageModel(
      [
        matched('aaaa00000001', 'polarpay', 0.781),
        matched('aaaa00000002', 'northbank', 0.8),
        buildCandidateRecord({ candidate_id: 'aaaa00000003', page: PAGE }),
        buildCandidateRecord({ candidate_id: 'aaaa00000004', page: null }),
      ],
      [brand('northbank', 'North Bank')],
    );

    expect(view.matchedText).toBe('2');
    expect(view.capturedText).toBe('of 3 captured pages');
    expect(view.brandsText).toBe('1 looks like North Bank and 1 like PolarPay.');
    expect(view.examples).toEqual([
      {
        candidateId: 'aaaa00000002',
        displayDomainName: 'aaaa00000002[.]example',
        brandName: 'North Bank',
        similarityText: '80.0%',
      },
      {
        candidateId: 'aaaa00000001',
        displayDomainName: 'aaaa00000001[.]example',
        brandName: 'PolarPay',
        similarityText: '78.1%',
      },
    ]);
  });

  it('sums up the brands the pages look like', () => {
    const one = buildImageModel([matched('aaaa00000001', 'polarpay', 0.8)], []);
    const same = buildImageModel(
      [matched('aaaa00000001', 'polarpay', 0.8), matched('aaaa00000002', 'polarpay', 0.79)],
      [],
    );
    const many = buildImageModel(
      [
        matched('aaaa00000001', 'polarpay', 0.8),
        matched('aaaa00000002', 'polarpay', 0.79),
        matched('aaaa00000003', 'polarpay', 0.78),
        matched('aaaa00000004', 'northbank', 0.8),
        matched('aaaa00000005', 'northbank', 0.8),
        matched('aaaa00000006', 'eastpay', 0.8),
        matched('aaaa00000007', 'westbank', 0.8),
      ],
      [
        brand('northbank', 'North Bank'),
        brand('eastpay', 'EastPay'),
        brand('westbank', 'WestBank'),
      ],
    );

    expect(one.brandsText).toBe('It looks like PolarPay.');
    expect(same.brandsText).toBe('All 2 look like PolarPay.');
    expect(many.brandsText).toBe(
      '3 look like PolarPay, 2 like North Bank and 2 like 2 other brands.',
    );
    expect(many.examples).toHaveLength(3);
  });

  it('says when no page looks like a brand, or none was captured', () => {
    expect(buildImageModel([buildCandidateRecord({ page: PAGE })], []).brandsText).toBe(
      'None looks like a brand right now.',
    );
    expect(buildImageModel([buildCandidateRecord()], []).brandsText).toBe(
      'No page has been captured yet.',
    );
  });

  it('leaves out the count of captured pages when the screenshots are withheld', () => {
    const withheld: PageFacts = { ...PAGE, screenshot: null };
    const view = buildImageModel(
      [
        buildCandidateRecord({
          candidate_id: 'aaaa00000001',
          page: { ...withheld, brand_match: { brand_id: 'polarpay', similarity: 0.8 } },
        }),
        buildCandidateRecord({ candidate_id: 'aaaa00000002', page: withheld }),
      ],
      [],
    );
    const none = buildImageModel([buildCandidateRecord({ page: withheld })], []);

    expect(view.matchedText).toBe('1');
    expect(view.capturedText).toBe('captured page looks like a brand');
    expect(view.brandsText).toBe('It looks like PolarPay.');
    expect(none.capturedText).toBe('captured pages look like a brand');
    expect(none.brandsText).toBe('None looks like a brand right now.');
  });

  it('leaves it out too when some matched pages have no published screenshot', () => {
    const view = buildImageModel(
      [
        matched('aaaa00000001', 'polarpay', 0.8),
        buildCandidateRecord({
          candidate_id: 'aaaa00000002',
          page: {
            ...PAGE,
            screenshot: null,
            brand_match: { brand_id: 'polarpay', similarity: 0.79 },
          },
        }),
      ],
      [],
    );

    expect(view.matchedText).toBe('2');
    expect(view.capturedText).toBe('captured pages look like a brand');
  });
});
