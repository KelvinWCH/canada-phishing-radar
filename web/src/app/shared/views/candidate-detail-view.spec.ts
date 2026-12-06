import type {
  CandidateDetailRecord,
  CandidateRecord,
  PageFacts,
  VisualCheckRecord,
} from '../models/site-data.models';
import {
  buildAssessment,
  buildCandidateDetailRecord,
  buildCandidateRecord,
  buildCombinedScoreRecord,
  buildScoreBreakdown,
  buildVisualCheck,
} from '../testing/candidate-records';
import {
  buildAssessmentView,
  buildCandidateDetailView,
  isCandidateId,
} from './candidate-detail-view';
import { NO_ASSESSMENT_REASONS_MESSAGE } from '../constants/candidate-detail-view.constants';

function viewWithDetail(
  detail: CandidateDetailRecord | null,
): ReturnType<typeof buildCandidateDetailView> {
  return buildCandidateDetailView({
    candidate: buildCandidateRecord(),
    candidates: [],
    detail,
    officialDomainNames: ['polarpay.test'],
    thresholds: null,
    campaigns: [],
    warnings: [],
    brandNameById: new Map(),
    reference: '2026-12-09T05:00:00Z',
  });
}

function readPageFact(view: ReturnType<typeof buildCandidateDetailView>): string {
  const row = view.evidenceFacts.rows.find((fact) => fact.kind === 'page');
  return row === undefined ? '' : [row.value, row.detail ?? ''].join(' ');
}

describe('candidate detail', () => {
  it('takes the breakdown and the name variants from the detail', () => {
    const view = viewWithDetail(buildCandidateDetailRecord());
    expect(view.breakdown?.model_version).toBe('risk-model-test');
    expect(view.nameVariants.map((row) => row.editKind)).toEqual([
      'without_phishing_words',
      'without_digits_and_hyphens',
      'dot_com',
      'without_brand_word',
    ]);
    expect(view.annotatedName.hasReasonMarks).toBe(true);
  });

  it('falls back on the reasons list without detail, keeping the name plain', () => {
    const view = viewWithDetail(null);
    expect(view.breakdown).toBeNull();
    expect(view.nameVariants).toEqual([]);
    expect(view.annotatedName.marks.reasons).toEqual([]);
  });

  it('shows neither when another model scored the candidate', () => {
    const view = viewWithDetail(
      buildCandidateDetailRecord({ score_breakdown: null, name_variants: null }),
    );
    expect(view.breakdown).toBeNull();
    expect(view.nameVariants).toEqual([]);
  });

  it('ignores a breakdown that does not end on the candidate’s score', () => {
    const view = viewWithDetail(
      buildCandidateDetailRecord({ score_breakdown: buildScoreBreakdown({ score: 0.5 }) }),
    );
    expect(view.breakdown).toBeNull();
    expect(view.nameVariants).toEqual([]);
  });

  it('has no score steps while the published score is the name score', () => {
    const view = viewWithDetail(buildCandidateDetailRecord());
    expect(view.isScoreCombined).toBe(false);
    expect(view.scoreSteps).toBeNull();
  });

  it('keeps the breakdown of the name score under a combined score, and lists what moved it', () => {
    const view = buildCandidateDetailView({
      candidate: buildCandidateRecord({
        risk_score: 0.97,
        risk_level: 'high',
        combined_score: buildCombinedScoreRecord({
          name_score: 0.72,
          name_level: 'medium',
          start_log_odds: 0.9445,
        }),
      }),
      candidates: [],
      detail: buildCandidateDetailRecord(),
      officialDomainNames: ['polarpay.test'],
      thresholds: null,
      campaigns: [],
      warnings: [],
      brandNameById: new Map(),
      reference: '2026-12-09T05:00:00Z',
    });

    expect(view.isScoreCombined).toBe(true);
    expect(view.breakdown?.score).toBe(0.72);
    expect(view.nameVariants).toHaveLength(4);
    expect(view.scoreSteps?.steps.map((step) => step.kind)).toEqual([
      'name_score',
      'signal',
      'score',
    ]);
    expect(view.scoreSteps?.steps.at(-1)?.valueText).toBe('0.97');
  });
});

describe('candidate detail view', () => {
  it('accepts only 12 lowercase hex characters as a candidate id', () => {
    expect(isCandidateId('0123456789ab')).toBe(true);
    expect(isCandidateId('polarpay.example')).toBe(false);
    expect(isCandidateId('0123456789AB')).toBe(false);
    expect(isCandidateId(undefined)).toBe(false);
  });

  it('links the campaign, the warnings and the visual brand name', () => {
    const candidate = buildCandidateRecord({
      campaign_id: 'cmp-1',
      regulator_warning_ids: ['w-1'],
      page: {
        title: 'Sign in',
        has_login_form: true,
        destination: null,
        form_targets: [],
        code: null,
        brand_match: { brand_id: 'polarpay', similarity: 0.8 },
        screenshot: null,
        captured_at: null,
        urlscan_result_url: null,
      },
    });
    const view = buildCandidateDetailView({
      candidate,
      candidates: [candidate],
      detail: null,
      officialDomainNames: [],
      thresholds: { high: 0.85, medium: 0.6 },
      campaigns: [
        {
          campaign_id: 'cmp-1',
          label: 'PolarPay · 2 domains',
          candidate_ids: [candidate.candidate_id],
          candidate_count: 1,
          brand_ids: ['polarpay'],
          max_risk_score: 0.72,
          risk_level: 'medium',
          first_seen_at: '2026-12-08T12:00:00Z',
          last_seen_at: '2026-12-08T18:00:00Z',
          shared_signals: [],
        },
      ],
      warnings: [
        {
          warning_id: 'w-1',
          regulator: 'OSC',
          title: 'Example Capital Markets Ltd.',
          kind: 'investor_alert',
          published_on: '2026-12-06',
          url: 'https://www.example.org/warning',
          named_domain_names: [],
          candidate_ids: [],
        },
      ],
      brandNameById: new Map([['polarpay', 'PolarPay']]),
      reference: '2026-12-09T05:00:00Z',
    });
    expect(view.campaign?.campaign_id).toBe('cmp-1');
    expect(view.warnings.map((warning) => warning.warning_id)).toEqual(['w-1']);
    expect(view.visualBrandName).toBe('PolarPay');
    expect(view.visualCheckStatus.kind).toBe('brand_match_only');
    expect(view.assessment.outcome).toBe('unclear');
  });
});

describe('visual brand match', () => {
  const page: PageFacts = {
    title: 'Sign in',
    has_login_form: true,
    destination: null,
    form_targets: [],
    code: null,
    brand_match: null,
    screenshot: null,
    captured_at: null,
    urlscan_result_url: null,
  };

  function viewFor(candidatePage: PageFacts | null): ReturnType<typeof buildCandidateDetailView> {
    return buildCandidateDetailView({
      candidate: buildCandidateRecord({ page: candidatePage }),
      candidates: [],
      detail: null,
      officialDomainNames: [],
      thresholds: null,
      campaigns: [],
      warnings: [],
      brandNameById: new Map(),
      reference: '2026-12-09T05:00:00Z',
    });
  }

  it('without the details file, finds no brand for our own screenshot without a match', () => {
    const view = viewFor({ ...page, screenshot: 'screenshots/0123456789abcdef.png' });
    expect(view.visualBrandName).toBeNull();
    expect(view.visualCheckStatus).toEqual({
      kind: 'brand_match_only',
      brandName: null,
      similarityText: null,
    });
    expect(readPageFact(view)).not.toContain('looks like');
  });

  it('counts a page without our screenshot, or no page, as never compared', () => {
    for (const candidatePage of [page, null]) {
      const view = viewFor(candidatePage);
      expect(view.visualCheckStatus.kind).toBe('no_screenshot');
    }
  });

  it('takes the newest check from the details file: a match, a miss or not checked yet', () => {
    const screenshotPage = { ...page, screenshot: 'screenshots/0123456789abcdef.png' };
    const viewWith = (
      visualCheck: VisualCheckRecord | null,
    ): ReturnType<typeof buildCandidateDetailView> =>
      buildCandidateDetailView({
        candidate: buildCandidateRecord({ page: screenshotPage }),
        candidates: [],
        detail: buildCandidateDetailRecord({ visual_check: visualCheck }),
        officialDomainNames: [],
        thresholds: null,
        campaigns: [],
        warnings: [],
        brandNameById: new Map([['polarpay', 'PolarPay']]),
        reference: '2026-12-09T05:00:00Z',
      });
    const match = viewWith(buildVisualCheck());
    expect(match.visualCheckStatus.kind).toBe('checked');
    expect(readPageFact(match)).toContain('Screenshot looks like PolarPay (78.1%)');
    const miss = viewWith(buildVisualCheck({ is_match: false, required_similarity: 0.82 }));
    expect(readPageFact(miss)).not.toContain('looks like');
    const notChecked = viewWith(null);
    expect(notChecked.visualCheckStatus.kind).toBe('not_checked');
    expect(readPageFact(notChecked)).not.toContain('looks like');
  });

  it('falls back to the brand id when the brand list lacks its name', () => {
    const view = viewFor({
      ...page,
      screenshot: 'screenshots/0123456789abcdef.png',
      brand_match: { brand_id: 'northwind', similarity: 0.81 },
    });
    expect(view.visualBrandName).toBe('northwind');
  });
});

describe('assessment view', () => {
  it('labels each reason and shows which way it points, in the published order', () => {
    const view = buildAssessmentView({
      outcome: 'phishing_signs',
      reasons: [
        {
          kind: 'reported_by_feed',
          points_to: 'phishing_signs',
          detail: 'Listed by Phishunt',
        },
        {
          kind: 'long_registered',
          points_to: 'probably_legitimate',
          detail: 'Registered on 2011-02-01, 15 years before we first saw it',
        },
        { kind: 'not_captured', points_to: 'unclear', detail: 'No page capture yet' },
      ],
    });

    expect(view.outcome).toBe('phishing_signs');
    expect(
      view.reasons.map((reason) => [reason.label, reason.direction.label, reason.direction.icon]),
    ).toEqual([
      ['Phishing feed', 'Sign of phishing', 'pi pi-arrow-up-right'],
      ['Long registration', 'Sign of a legitimate site', 'pi pi-arrow-down-right'],
      ['Not captured', 'Note', 'pi pi-minus'],
    ]);
    expect(view.reasons.map((reason) => reason.detail)).toEqual([
      'Listed by Phishunt',
      'Registered on 2011-02-01, 15 years before we first saw it',
      'No page capture yet',
    ]);
  });

  it('gives each direction its own icon and tone, so color is never the only cue', () => {
    const view = buildAssessmentView(buildAssessment('probably_legitimate'));
    expect(view.reasons.map((reason) => reason.pointsTo)).toEqual([
      'probably_legitimate',
      'probably_legitimate',
    ]);
    expect(view.reasons.every((reason) => reason.direction.tone === 'good')).toBe(true);
  });

  it('keeps an assessment without reasons, for the page to say no rule found a sign', () => {
    const view = buildAssessmentView({ outcome: 'unclear', reasons: [] });
    expect(view.reasons).toEqual([]);
    expect(NO_ASSESSMENT_REASONS_MESSAGE).toBe('No rule found a sign either way');
  });
});

describe('shared evidence links', () => {
  function viewAmong(
    candidate: CandidateRecord,
    candidates: readonly CandidateRecord[],
  ): ReturnType<typeof buildCandidateDetailView> {
    return buildCandidateDetailView({
      candidate,
      candidates,
      detail: null,
      officialDomainNames: [],
      thresholds: null,
      campaigns: [],
      warnings: [],
      brandNameById: new Map(),
      reference: '2026-12-09T05:00:00Z',
    });
  }

  it('links each shared fact to the list by the candidate’s id, and leaves the rest out', () => {
    const hosting = { asn: 64500, asn_name: 'Example Hosting', country: null };
    const candidate = buildCandidateRecord({ candidate_id: '00000000000a', hosting });
    const others = [
      buildCandidateRecord({ candidate_id: '00000000000b', hosting }),
      buildCandidateRecord({ candidate_id: '00000000000c', hosting }),
    ];
    expect(viewAmong(candidate, [candidate, ...others]).sharedLinks).toEqual({
      asn: {
        text: 'Shared with 2 other candidates',
        queryParams: { shared: 'asn', sharedWith: '00000000000a', assessment: 'all' },
      },
      registrar: null,
      page_title: null,
    });
  });

  it('shows no link when nothing is shared', () => {
    const candidate = buildCandidateRecord();
    expect(viewAmong(candidate, [candidate]).sharedLinks).toEqual({
      asn: null,
      registrar: null,
      page_title: null,
    });
  });
});
