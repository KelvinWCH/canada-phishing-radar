import { buildScoreSteps } from '../components/score-steps-view';
import type {
  AssessmentRecord,
  CampaignRecord,
  CandidateDetailRecord,
  CandidateRecord,
  RegulatorWarningRecord,
  ScoreBreakdownRecord,
  Thresholds,
} from '../models/site-data.models';
import { hasCombinedScore, nameScoreOf } from '../formats/combined-score';
import { labelUnlessRepeated } from '../formats/reason-label';
import { toSharedQueryParams } from './candidate-filter';
import { countSharingCandidates, describeSharedCount } from './shared-evidence';
import { buildAnnotatedName } from './annotated-name-view';
import { buildEvidenceFacts } from '../../candidates/evidence-facts-view';
import { buildEvidenceSentence } from './evidence-sentence-view';
import { buildNameVariantRows } from './name-variants-view';
import { buildVisualCheckStatus, findScreenshotMatch } from './visual-check-view';
import type {
  AssessmentView,
  SharedEvidenceLink,
  CandidateDetailView,
} from '../models/candidate-detail-view.models';
import type { SharedFact } from '../models/shared-evidence.models';
import {
  ASSESSMENT_DIRECTION_PRESENTATION,
  ASSESSMENT_REASON_KIND_LABELS,
} from '../constants/contract-labels.constants';

const CANDIDATE_ID_PATTERN = /^[0-9a-f]{12}$/;

export function isCandidateId(value: string | undefined): value is string {
  return value !== undefined && CANDIDATE_ID_PATTERN.test(value);
}

/** The assessment as the detail page lists it, in the order the pipeline published it. */
export function buildAssessmentView(assessment: AssessmentRecord): AssessmentView {
  return {
    outcome: assessment.outcome,
    reasons: assessment.reasons.map((reason) => ({
      kind: reason.kind,
      label: labelUnlessRepeated(ASSESSMENT_REASON_KIND_LABELS[reason.kind], reason.detail),
      detail: reason.detail,
      pointsTo: reason.points_to,
      direction: ASSESSMENT_DIRECTION_PRESENTATION[reason.points_to],
    })),
  };
}

const SCORE_TOLERANCE = 0.0005;

/**
 * The breakdown, when there is one and it ends on the candidate's name score (it always should; one
 * that didn't would contradict the figure above it, so the page keeps the reasons list instead).
 */
export function findUsableBreakdown(
  candidate: CandidateRecord,
  detail: CandidateDetailRecord | null,
): ScoreBreakdownRecord | null {
  const breakdown = detail?.score_breakdown ?? null;
  if (breakdown === null || Math.abs(breakdown.score - nameScoreOf(candidate)) > SCORE_TOLERANCE) {
    return null;
  }
  return breakdown;
}

function buildSharedLinks(
  candidate: CandidateRecord,
  candidates: readonly CandidateRecord[],
): Readonly<Record<SharedFact, SharedEvidenceLink | null>> {
  const countByFact = countSharingCandidates(candidate, candidates);
  const linkFor = (fact: SharedFact): SharedEvidenceLink | null => {
    const text = describeSharedCount(countByFact[fact]);
    return text === null
      ? null
      : { text, queryParams: toSharedQueryParams({ fact, candidateId: candidate.candidate_id }) };
  };
  return {
    asn: linkFor('asn'),
    registrar: linkFor('registrar'),
    page_title: linkFor('page_title'),
  };
}

export function buildCandidateDetailView(input: {
  candidate: CandidateRecord;
  candidates: readonly CandidateRecord[];
  detail: CandidateDetailRecord | null;
  officialDomainNames: readonly string[];
  thresholds: Thresholds | null;
  campaigns: readonly CampaignRecord[];
  warnings: readonly RegulatorWarningRecord[];
  brandNameById: ReadonlyMap<string, string>;
  reference: string;
}): CandidateDetailView {
  const { candidate, detail } = input;
  const visualBrandId = candidate.page?.brand_match?.brand_id ?? null;
  const visualBrandName =
    visualBrandId === null ? null : (input.brandNameById.get(visualBrandId) ?? visualBrandId);
  const warningIds = new Set(candidate.regulator_warning_ids);
  const breakdown = findUsableBreakdown(candidate, detail);
  const visualCheckStatus = buildVisualCheckStatus({
    candidate,
    detail,
    brandNameById: input.brandNameById,
  });
  const sharedLinks = buildSharedLinks(candidate, input.candidates);
  return {
    candidate,
    assessment: buildAssessmentView(candidate.assessment),
    thresholds: input.thresholds,
    scoreSteps: buildScoreSteps(candidate),
    isScoreCombined: hasCombinedScore(candidate),
    visualBrandName,
    visualCheckStatus,
    campaign:
      input.campaigns.find((campaign) => campaign.campaign_id === candidate.campaign_id) ?? null,
    warnings: input.warnings.filter(
      (warning) =>
        warningIds.has(warning.warning_id) ||
        warning.candidate_ids.includes(candidate.candidate_id),
    ),
    breakdown,
    annotatedName: buildAnnotatedName({
      candidate,
      breakdown,
      officialDomainNames: input.officialDomainNames,
    }),
    evidenceSentence: buildEvidenceSentence({
      candidate,
      visualBrandName,
      reference: input.reference,
    }),
    nameVariants:
      breakdown === null
        ? []
        : buildNameVariantRows(detail?.name_variants ?? [], nameScoreOf(candidate)),
    sharedLinks,
    evidenceFacts: buildEvidenceFacts({
      candidate,
      sharedLinks,
      screenshotMatch: findScreenshotMatch(visualCheckStatus),
    }),
  };
}
