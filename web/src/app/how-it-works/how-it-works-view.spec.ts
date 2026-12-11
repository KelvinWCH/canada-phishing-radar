import {
  buildAccuracySummary,
  buildExampleFacts,
  buildHowItWorksView,
  buildNodeCaptions,
  buildStepFigures,
  buildTrainingSummary,
  countHighByNameIn24h,
  describeLiveRate,
  joinWithAnd,
  pickTourExample,
  rankOutcomeExamples,
} from './how-it-works-view';
import {
  buildAssessment,
  buildCandidateRecord,
  buildCombinedScoreRecord,
} from '../shared/testing/candidate-records';
import { buildModelFile, buildOverviewFile } from '../shared/testing/model-page-files';
import { buildReviewsFile, buildReviewsFineTuning } from '../shared/testing/reviews-files';
import type {
  CandidateRecord,
  PageFacts,
  SourceRowCounts,
} from '../shared/models/site-data.models';

const PAGE: PageFacts = {
  brand_match: null,
  captured_at: '2026-12-08T13:00:00Z',
  code: null,
  destination: null,
  form_targets: [],
  has_login_form: false,
  screenshot: null,
  title: null,
  urlscan_result_url: null,
};

describe('joinWithAnd', () => {
  it('joins one, two and three parts as a sentence would', () => {
    expect(joinWithAnd([])).toBe('');
    expect(joinWithAnd(['a'])).toBe('a');
    expect(joinWithAnd(['a', 'b'])).toBe('a and b');
    expect(joinWithAnd(['a', 'b', 'c'])).toBe('a, b and c');
  });
});

describe('describeLiveRate', () => {
  it('says the live rate in full, as the map does, and nothing for no rate', () => {
    expect(describeLiveRate(13_481)).toBe('13,481 a minute, live');
    expect(describeLiveRate(null)).toBeNull();
    expect(describeLiveRate(0)).toBeNull();
  });
});

describe('rankOutcomeExamples and pickTourExample', () => {
  const plain = buildCandidateRecord({
    candidate_id: 'aaaaaaaaaaa1',
    assessment: buildAssessment('phishing_signs'),
  });
  const fromFeed = buildCandidateRecord({
    candidate_id: 'aaaaaaaaaaa2',
    sources: ['openphish'],
    page: { ...PAGE, brand_match: { brand_id: 'polarpay', similarity: 0.9 } },
    assessment: buildAssessment('phishing_signs'),
  });
  const matched = buildCandidateRecord({
    candidate_id: 'aaaaaaaaaaa3',
    page: { ...PAGE, brand_match: { brand_id: 'polarpay', similarity: 0.9 } },
    assessment: buildAssessment('phishing_signs'),
  });
  const unclear = buildCandidateRecord({
    candidate_id: 'aaaaaaaaaaa4',
    assessment: buildAssessment('unclear'),
  });

  it('puts a matched screenshot from the certificate logs first', () => {
    expect(
      rankOutcomeExamples([plain, fromFeed, matched, unclear], 'phishing_signs').map(
        (candidate) => candidate.candidate_id,
      ),
    ).toEqual(['aaaaaaaaaaa3', 'aaaaaaaaaaa2', 'aaaaaaaaaaa1']);
  });

  it('follows a name with signs of phishing, else the next outcome, else none', () => {
    expect(pickTourExample([unclear, plain])?.candidate_id).toBe('aaaaaaaaaaa1');
    expect(pickTourExample([unclear])?.candidate_id).toBe('aaaaaaaaaaa4');
    expect(pickTourExample([])).toBeNull();
  });
});

describe('countHighByNameIn24h', () => {
  it('counts names first seen in the last day that the name alone scores high', () => {
    const candidates: CandidateRecord[] = [
      buildCandidateRecord({ risk_level: 'high', first_seen_at: '2026-12-09T01:00:00Z' }),
      buildCandidateRecord({
        risk_level: 'high',
        first_seen_at: '2026-12-09T02:00:00Z',
        combined_score: buildCombinedScoreRecord({ name_level: 'medium' }),
      }),
      buildCandidateRecord({
        risk_level: 'medium',
        first_seen_at: '2026-12-09T03:00:00Z',
        combined_score: buildCombinedScoreRecord({ name_level: 'high', name_score: 0.9 }),
      }),
      buildCandidateRecord({ risk_level: 'high', first_seen_at: '2026-12-07T01:00:00Z' }),
    ];

    expect(countHighByNameIn24h(candidates, '2026-12-09T05:00:00Z')).toBe(2);
  });
});

describe('buildExampleFacts', () => {
  it('tells what happened to the name at each of the five steps', () => {
    const candidate = buildCandidateRecord({
      certificate: { issuer: "Let's Encrypt", not_before: null, san_count: 1 },
      registration: { registered_on: '2026-12-06', age_days: 2, registrar: null },
      page: { ...PAGE, brand_match: { brand_id: 'polarpay', similarity: 0.91 } },
      reasons: [
        { feature: 'a', label: 'Brand plus a word', contribution: 0.9 },
        { feature: 'b', label: 'New ending', contribution: 0.2 },
        { feature: 'c', label: 'Short name', contribution: -0.3 },
      ],
      risk_score: 0.93,
      risk_level: 'high',
      combined_score: buildCombinedScoreRecord(),
      assessment: buildAssessment('phishing_signs'),
    });

    const facts = buildExampleFacts(candidate);

    expect(facts).toHaveLength(5);
    expect(facts[0]).toEqual([
      {
        kind: 'text',
        label: 'First seen',
        text: "Dec 8, 2026, 12:00 UTC, in a Let's Encrypt certificate",
      },
    ]);
    expect(facts[1]).toEqual([
      { kind: 'text', label: 'Looks like', text: 'PolarPay' },
      { kind: 'match', label: 'How', matchLabel: 'Brand + word', matchedText: 'polarpay' },
    ]);
    expect(facts[2]).toEqual([
      { kind: 'score', label: 'Name score', scoreText: '0.40', level: 'medium' },
      { kind: 'text', label: 'Pushed up by', text: 'Brand plus a word and New ending' },
    ]);
    expect(facts[3]).toEqual([
      { kind: 'text', label: 'Registered', text: 'Dec 6, 2026' },
      { kind: 'text', label: 'The page', text: 'Looks like PolarPay’s own page' },
      { kind: 'outcome', label: 'Second look', outcome: 'phishing_signs' },
    ]);
    expect(facts[4]).toEqual([
      { kind: 'score', label: 'Final score', scoreText: '0.93', level: 'high' },
      { kind: 'text', label: 'Moved by', text: 'Registered within a week' },
    ]);
  });

  it('names the feeds that reported a name, and says what is not known yet', () => {
    const candidate = buildCandidateRecord({
      sources: ['openphish', 'phishtank'],
      reasons: [],
    });

    const facts = buildExampleFacts(candidate);

    expect(facts[0]?.[0]).toEqual({
      kind: 'text',
      label: 'First seen',
      text: 'Dec 8, 2026, 12:00 UTC, reported by OpenPhish and PhishTank',
    });
    expect(facts[2]).toHaveLength(1);
    expect(facts[3]?.slice(0, 2)).toEqual([
      { kind: 'text', label: 'Registered', text: 'Not found yet' },
      { kind: 'text', label: 'The page', text: 'Not captured yet' },
    ]);
    expect(facts[4]).toEqual([
      { kind: 'score', label: 'Score', scoreText: '0.72', level: 'medium' },
    ]);
  });

  it('names the brand a page looks like when it is another brand, and a page like no brand', () => {
    const otherBrand = buildCandidateRecord({
      page: { ...PAGE, brand_match: { brand_id: 'mapleshop', similarity: 0.8 } },
    });
    const signIn = buildCandidateRecord({ page: { ...PAGE, has_login_form: true } });
    const brands = new Map([['mapleshop', 'MapleShop']]);

    expect(buildExampleFacts(otherBrand, brands)[3]?.[1]).toEqual({
      kind: 'text',
      label: 'The page',
      text: 'Looks like MapleShop’s own page',
    });
    expect(buildExampleFacts(signIn)[3]?.[1]).toEqual({
      kind: 'text',
      label: 'The page',
      text: 'Has a sign-in form, but looks like no brand',
    });
  });

  it('says when no fact beyond the name moved the final score', () => {
    const candidate = buildCandidateRecord({
      combined_score: buildCombinedScoreRecord({ signals: [] }),
    });

    expect(buildExampleFacts(candidate)[4]?.[1]).toEqual({
      kind: 'text',
      label: 'Moved by',
      text: 'No fact beyond the name moved it',
    });
  });
});

describe('buildStepFigures and buildNodeCaptions', () => {
  const { totals } = buildOverviewFile();

  it('gives each step its counts and the time they cover', () => {
    const figures = buildStepFigures(totals, 3, 40);

    expect(figures.map((figure) => figure.windowLabel)).toEqual([
      'Last 24 hours',
      'Last 24 hours',
      'Last 24 hours',
      'Last 24 hours',
      'On the site now',
    ]);
    expect(figures[0]).toEqual({
      windowLabel: 'Last 24 hours',
      main: { valueText: '1.4M', label: 'certificates' },
      extra: { valueText: '6,000', label: 'reported URLs' },
    });
    expect(figures[2]?.main).toEqual({ valueText: '3', label: 'scored high risk' });
    expect(figures[3]?.main).toEqual({ valueText: '40', label: 'pages opened in the sandbox' });
    expect(figures[4]).toEqual({
      windowLabel: 'On the site now',
      main: { valueText: '32', label: 'suspected lookalikes' },
      extra: { valueText: '2', label: 'campaigns' },
    });
  });

  it('counts the signs of phishing on the site when the sandbox count is unknown', () => {
    expect(buildStepFigures(totals, 3, null)[3]).toEqual({
      windowLabel: 'On the site now',
      main: { valueText: '20', label: 'show signs of phishing' },
      extra: null,
    });
  });

  it('puts a count with its time under the boxes that have one', () => {
    const captions = buildNodeCaptions(totals, 3);

    expect(captions.certificates).toBe('1.4M in 24 h');
    expect(captions.candidates).toBe('5 in 24 h');
    expect(captions.score).toBe('3 high in 24 h');
    expect(captions.second_look).toBe('20 signs of phishing');
    expect(captions.campaigns).toBe('2 campaigns');
    expect(captions.site).toBe('32 suspected');
    expect(captions.sandbox).toBeNull();
  });
});

describe('buildAccuracySummary', () => {
  it('says how often the name score is right at the high cut-off, in tens', () => {
    expect(buildAccuracySummary(buildModelFile())).toEqual({
      testedText: '200',
      flaggedRightInTen: 9,
      caughtInTen: 6,
      caughtText: 'about 6 in 10',
      label:
        'On 200 names held back from its training data, 9 in 10 of the names it scored high were ' +
        'phishing, and it caught about 6 in 10 of the phishing names. Those names come from ' +
        'public lists, not from the live stream on this site.',
    });
  });

  it('says "about half" for five in ten, and nothing without a model', () => {
    const model = buildModelFile();
    const halfway = buildModelFile({
      threshold_checks: model.threshold_checks.map((check) => ({ ...check, test_recall: 0.5378 })),
    });

    expect(buildAccuracySummary(halfway)?.caughtText).toBe('about half');
    expect(buildAccuracySummary(null)).toBeNull();
  });
});

describe('buildTrainingSummary', () => {
  it('names the public sources, the split and the live names it was fine-tuned on', () => {
    const summary = buildTrainingSummary(
      buildModelFile(),
      buildReviewsFile({
        fine_tuning: buildReviewsFineTuning(),
      }),
    );

    expect(summary?.sourcesText).toBe(
      'Learned from the PhiUSIIL dataset (UCI) and four phishing feeds, split by domain.',
    );
    expect(summary?.fineTuningText).toBe(
      'Fine-tuned on 14 reviewed live names: 6 real lookalikes and 8 false alarms.',
    );
    expect(summary?.splitText).toBe(
      'Split 70 / 15 / 15 by domain into training, validation and test sets.',
    );
    expect(summary?.sources).toEqual([
      {
        name: 'PhiUSIIL Phishing URL dataset',
        note: 'UCI, CC BY 4.0',
        phishingText: '100',
        legitimateText: '700',
      },
      {
        name: 'Four phishing feeds',
        note: 'PhishTank, OpenPhish, Phishunt, Phishing.Database',
        phishingText: '200',
        legitimateText: '—',
      },
    ]);
    expect(summary?.fineTuning).toEqual([
      {
        name: 'Reviewed live names',
        note: 'labelled from their stored evidence',
        lookalikeText: '6',
        otherText: '8',
      },
      {
        name: 'Ordinary certificate names',
        note: 'a sample of names the filter let through',
        lookalikeText: '—',
        otherText: '400',
      },
    ]);
  });

  it('says the top of the Tranco list it read, and leaves the fine-tuning out without reviews', () => {
    const tranco: SourceRowCounts = {
      source: 'tranco',
      license: 'Free for research',
      rows_read: 250_000,
      ip_hosts_skipped: 0,
      unparseable_rows_skipped: 0,
      public_suffix_names_skipped: 0,
      official_domain_names_dropped: 0,
      conflicting_rows_dropped: 0,
      duplicate_rows_dropped: 23_280,
      phishing_rows_kept: 0,
      legitimate_rows_kept: 226_720,
    };
    const withTranco = buildModelFile({
      source_row_counts: [...buildModelFile().source_row_counts, tranco],
    });

    const summary = buildTrainingSummary(withTranco, null);

    expect(summary?.sourcesText).toContain(
      'Learned from the PhiUSIIL dataset (UCI), four phishing feeds and the Tranco list of top sites, split by domain.',
    );
    expect(summary?.sources[2]).toEqual({
      name: 'Tranco top sites',
      note: 'from the top 250,000',
      phishingText: '—',
      legitimateText: '226,720',
    });
    expect(summary?.fineTuningText).toBeNull();
    expect(summary?.fineTuning).toEqual([]);
  });

  it('names a source it has no name for in words', () => {
    const model = buildModelFile();
    const demo = buildModelFile({
      source_row_counts: model.source_row_counts.map((row) => ({
        ...row,
        source: `demo_${row.source}_names`,
        license: 'Synthetic',
      })),
    });

    const summary = buildTrainingSummary(demo, null);

    expect(summary?.sourcesText).toContain(
      'Learned from demo phiusiil names and demo phishing feeds names, split by domain.',
    );
    expect(summary?.sources.map((row) => [row.name, row.note])).toEqual([
      ['Demo phiusiil names', 'Synthetic'],
      ['Demo phishing feeds names', 'Synthetic'],
    ]);
  });

  it('has nothing to say without a model', () => {
    expect(buildTrainingSummary(null, null)).toBeNull();
  });
});

describe('buildHowItWorksView', () => {
  it('builds the five steps with the example, the counts and the cards', () => {
    const view = buildHowItWorksView({
      overview: buildOverviewFile(),
      candidates: {
        generated_at: '2026-12-09T05:00:00Z',
        candidates: [
          buildCandidateRecord({
            candidate_id: 'aaaaaaaaaaa1',
            assessment: buildAssessment('phishing_signs'),
          }),
        ],
      },
      brands: null,
      pipelineHealth: null,
      model: buildModelFile(),
      reviews: null,
    });

    expect(view.steps.map((step) => step.verb)).toEqual([
      'Watch',
      'Spot',
      'Score',
      'Check',
      'Publish',
    ]);
    expect(view.steps.map((step) => step.index)).toEqual([0, 1, 2, 3, 4]);
    expect(view.steps[0]?.line).toBe('Streams every new website certificate from the public logs.');
    expect(view.steps[0]?.inside[0]?.line).toBe('a live stream from the public logs');
    expect(view.steps[0]?.facts[0]?.label).toBe('First seen');
    expect(view.example).toEqual({
      candidateId: 'aaaaaaaaaaa1',
      displayDomainName: 'polarpay-login[.]example',
      brandName: 'PolarPay',
    });
    expect(view.intro).toContain('Reads every new website certificate as it is issued');
    expect(view.accuracy?.flaggedRightInTen).toBe(9);
    expect(view.training?.fineTuningText).toBeNull();
  });
});
