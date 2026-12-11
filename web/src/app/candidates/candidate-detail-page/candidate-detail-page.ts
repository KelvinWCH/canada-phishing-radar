import {
  ChangeDetectionStrategy,
  Component,
  computed,
  effect,
  inject,
  input,
  linkedSignal,
} from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { NgTemplateOutlet } from '@angular/common';
import { RouterLink } from '@angular/router';
import { Title } from '@angular/platform-browser';
import { Tooltip } from 'primeng/tooltip';
import { catchError, forkJoin, of } from 'rxjs';
import { ScoreWaterfall } from '../score-waterfall/score-waterfall';
import { AssessmentBadge } from '../../shared/components/assessment-badge/assessment-badge';
import { EmptyState } from '../../shared/components/empty-state/empty-state';
import { ExternalLink } from '../../shared/components/external-link/external-link';
import { Hint } from '../../shared/components/hint/hint';
import { LoadState } from '../../shared/components/load-state/load-state';
import { ModelShapeNotice } from '../model-shape-notice/model-shape-notice';
import { ReasonBars } from '../../shared/components/reason-bars/reason-bars';
import { RiskBadge } from '../../shared/components/risk-badge/risk-badge';
import { ScoreMeter } from '../../shared/components/score-meter/score-meter';
import { SuspectedText } from '../../shared/components/suspected-text/suspected-text';
import { findPublishedThresholds, hasCombinedScore } from '../../shared/formats/combined-score';
import { formatScore } from '../../shared/formats/number-format';
import { formatDate } from '../../shared/formats/time-format';
import { SiteDataLoader } from '../../shared/services/site-data-loader.service';
import { buildCandidateDetailView, isCandidateId } from '../../shared/views/candidate-detail-view';
import { ConnectionsGraph } from '../connections-graph/connections-graph';
import { buildConnectionsGraph } from '../connections-graph-view';
import { FindingsCard } from '../findings-card/findings-card';
import { PageCapturePanel } from '../page-capture-panel/page-capture-panel';
import { ScoreSteps } from '../score-steps/score-steps';
import type { CandidateDetailView } from '../../shared/models/candidate-detail-view.models';
import {
  MATCH_KIND_DESCRIPTIONS,
  MATCH_KIND_LABELS,
  REGULATOR_WARNING_KIND_LABELS,
} from '../../shared/constants/contract-labels.constants';

const WATERFALL_HINT =
  'SHAP splits the score into one push per feature, biggest first. Calibration maps the total to 0 to 1.';

const SCORE_STEPS_HINT = 'The name score, then a fixed step, set by hand, per fact found.';

const SITE_NAME = 'Phishing Radar';

/**
 * One candidate, signal first: its name, level, score and assessment and the evidence in a
 * sentence; its score with the facts beyond the name that moved it and how the model scored the
 * name (a SHAP waterfall); beside them the evidence and a small network of the names that share
 * its suspected campaign or a record with it; what the model makes of the name after one edit,
 * placed under whichever column is shorter; then the page capture and the brand check.
 */
@Component({
  selector: 'app-candidate-detail-page',
  imports: [
    AssessmentBadge,
    ConnectionsGraph,
    EmptyState,
    ExternalLink,
    FindingsCard,
    Hint,
    LoadState,
    ModelShapeNotice,
    NgTemplateOutlet,
    PageCapturePanel,
    ReasonBars,
    RiskBadge,
    RouterLink,
    ScoreMeter,
    ScoreSteps,
    ScoreWaterfall,
    SuspectedText,
    Tooltip,
  ],
  templateUrl: './candidate-detail-page.html',
  styleUrl: './candidate-detail-page.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class CandidateDetailPage {
  readonly id = input<string>();

  private readonly loader = inject(SiteDataLoader);
  private readonly title = inject(Title);

  protected readonly data = rxResource({
    params: () => ({ id: this.id() }),
    stream: ({ params }) =>
      forkJoin({
        candidates: this.loader.loadCandidates(),
        candidateDetails: this.loader
          .loadCandidateDetails(params.id)
          .pipe(catchError(() => of(null))),
        model: this.loader.loadModel().pipe(catchError(() => of(null))),
        combinedScore: this.loader.loadCombinedScore().pipe(catchError(() => of(null))),
        campaigns: this.loader.loadCampaigns().pipe(catchError(() => of(null))),
        warnings: this.loader.loadRegulatorWarnings().pipe(catchError(() => of(null))),
        brands: this.loader.loadBrands().pipe(catchError(() => of(null))),
        graph: this.loader.loadGraph().pipe(catchError(() => of(null))),
      }),
  });

  protected readonly activeFeature = linkedSignal<string | null>(() => {
    this.id();
    return null;
  });

  protected readonly connections = computed(() => {
    const view = this.view();
    if (!this.data.hasValue() || view === null || view === 'missing') {
      return null;
    }
    const { graph, candidates } = this.data.value();
    return buildConnectionsGraph({
      candidate: view.candidate,
      candidates: candidates.candidates,
      campaign: view.campaign,
      graph,
    });
  });

  protected readonly view = computed<CandidateDetailView | 'missing' | null>(() => {
    if (!this.data.hasValue()) {
      return null;
    }
    const id = this.id();
    const { candidates, candidateDetails, model, combinedScore, campaigns, warnings, brands } =
      this.data.value();
    const candidate = isCandidateId(id)
      ? candidates.candidates.find((record) => record.candidate_id === id)
      : undefined;
    if (candidate === undefined) {
      return 'missing';
    }
    const brand = brands?.brands.find((record) => record.brand_id === candidate.brand_id);
    return buildCandidateDetailView({
      candidate,
      candidates: candidates.candidates,
      detail:
        candidateDetails?.candidates.find(
          (record) => record.candidate_id === candidate.candidate_id,
        ) ?? null,
      officialDomainNames: brand?.official_domain_names ?? [],
      thresholds: findPublishedThresholds({
        combinedScore,
        model,
        isScoreCombined: hasCombinedScore(candidate),
      }),
      campaigns: campaigns?.campaigns ?? [],
      warnings: warnings?.warnings ?? [],
      brandNameById: new Map(brands?.brands.map((brand) => [brand.brand_id, brand.display_name])),
      reference: candidates.generated_at,
    });
  });

  /**
   * Under "If the name were…" on a combined score: the variants are name-model scores, whose own
   * cut-offs differ from the published score's, so their levels can differ from the one above.
   */
  protected readonly variantsNote = computed(() => {
    const view = this.view();
    if (!this.data.hasValue() || view === null || view === 'missing' || !view.isScoreCombined) {
      return null;
    }
    const thresholds = this.data.value().model?.thresholds ?? null;
    const scale =
      thresholds === null
        ? ''
        : ` High starts at ${formatScore(thresholds.high)}, medium at ${formatScore(thresholds.medium)}.`;
    return `Name model scores, before any evidence.${scale}`;
  });

  constructor() {
    effect(() => {
      const view = this.view();
      if (view !== null && view !== 'missing') {
        this.title.setTitle(`${view.candidate.display_domain_name} · ${SITE_NAME}`);
      }
    });
  }

  protected readonly mapQueryParams = computed(() => {
    const id = this.id();
    return isCandidateId(id) ? { focus: id } : {};
  });

  protected readonly waterfallHint = WATERFALL_HINT;
  protected readonly scoreStepsHint = SCORE_STEPS_HINT;
  protected readonly matchKindLabels = MATCH_KIND_LABELS;
  protected readonly matchKindDescriptions = MATCH_KIND_DESCRIPTIONS;
  protected readonly warningKindLabels = REGULATOR_WARNING_KIND_LABELS;
  protected readonly formatDate = formatDate;
  protected readonly formatScore = formatScore;
}
