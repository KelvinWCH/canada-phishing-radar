import type {
  AssessmentOutcome,
  AssessmentReasonKind,
  CampaignRecord,
  CandidateRecord,
  RegulatorWarningRecord,
  ScoreBreakdownRecord,
  Thresholds,
} from './site-data.models';
import type { EvidenceFactsView } from '../../candidates/models/evidence-facts-view.models';
import type { ScoreStepsView } from './score-steps-view.models';
import type { StatusPresentation } from './contract-labels.models';
import type { AnnotatedName } from './annotated-name-view.models';
import type { NameVariantRow } from './name-variants-view.models';
import type { SharedFact } from './shared-evidence.models';
import type { VisualCheckStatus } from './visual-check-view.models';

/**
 * One fact behind the assessment: which way it points, a short label (null when the sentence
 * already starts with it) and its sentence.
 */
export interface AssessmentReasonView {
  readonly kind: AssessmentReasonKind;
  readonly label: string | null;
  readonly detail: string;
  readonly pointsTo: AssessmentOutcome;
  readonly direction: StatusPresentation;
}

export interface AssessmentView {
  readonly outcome: AssessmentOutcome;
  readonly reasons: readonly AssessmentReasonView[];
}

/** "Shared with 3 other candidates" beside a fact, linking to the list filtered to them. */
export interface SharedEvidenceLink {
  readonly text: string;
  readonly queryParams: Readonly<Record<string, string>>;
}

export interface CandidateDetailView {
  readonly candidate: CandidateRecord;
  readonly assessment: AssessmentView;
  readonly thresholds: Thresholds | null;
  readonly scoreSteps: ScoreStepsView | null;
  readonly isScoreCombined: boolean;
  readonly visualBrandName: string | null;
  readonly visualCheckStatus: VisualCheckStatus;
  readonly campaign: CampaignRecord | null;
  readonly warnings: readonly RegulatorWarningRecord[];
  readonly breakdown: ScoreBreakdownRecord | null;
  readonly annotatedName: AnnotatedName;
  readonly evidenceSentence: string | null;
  readonly nameVariants: readonly NameVariantRow[];
  readonly sharedLinks: Readonly<Record<SharedFact, SharedEvidenceLink | null>>;
  readonly evidenceFacts: EvidenceFactsView;
}
