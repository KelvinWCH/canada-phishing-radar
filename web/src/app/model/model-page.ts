import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { catchError, forkJoin, of } from 'rxjs';
import { EmptyState } from '../shared/components/empty-state/empty-state';
import { FinePrint } from '../shared/components/fine-print/fine-print';
import { LoadState } from '../shared/components/load-state/load-state';
import { PageHeader } from '../shared/components/page-header/page-header';
import { RiskBadge } from '../shared/components/risk-badge/risk-badge';
import { SuspectedText } from '../shared/components/suspected-text/suspected-text';
import { isCombinedScorePublished } from '../shared/formats/combined-score';
import { InView } from '../shared/motion/in-view';
import { SiteDataLoader } from '../shared/services/site-data-loader.service';
import type { ImageModelView, ModelPageView, WorkedExample } from './models/model-page-view.models';
import {
  buildAccuracyFigures,
  buildFeatures,
  buildImageModel,
  buildModelMeta,
  buildScoreSteps,
  buildWorkedExample,
} from './model-page-view';

/**
 * The two models behind a score, kept short: how a name gets its score, how often the name model is
 * right, the features it reads, and what the image model makes of the captured pages.
 */
@Component({
  selector: 'app-model-page',
  imports: [
    EmptyState,
    FinePrint,
    InView,
    LoadState,
    PageHeader,
    RiskBadge,
    RouterLink,
    SuspectedText,
  ],
  templateUrl: './model-page.html',
  styleUrl: './model-page.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ModelPage {
  private readonly loader = inject(SiteDataLoader);

  protected readonly data = rxResource({
    stream: () =>
      forkJoin({
        model: this.loader.loadModel(),
        overview: this.loader.loadOverview().pipe(catchError(() => of(null))),
        combinedScore: this.loader.loadCombinedScore().pipe(catchError(() => of(null))),
        manifest: this.loader.loadManifest().pipe(catchError(() => of(null))),
      }),
  });

  private readonly captures = rxResource({
    stream: () =>
      forkJoin({
        candidates: this.loader.loadCandidates(),
        brands: this.loader.loadBrands().pipe(catchError(() => of(null))),
      }),
  });

  protected readonly view = computed<ModelPageView | 'untrained' | null>(() => {
    if (!this.data.hasValue()) {
      return null;
    }
    const { model, overview, combinedScore, manifest } = this.data.value();
    if (model === null) {
      return 'untrained';
    }
    return {
      meta: buildModelMeta(model),
      steps: buildScoreSteps({
        model,
        overview,
        combinedScore,
        isScoreCombined: combinedScore !== null || isCombinedScorePublished(manifest),
      }),
      figures: buildAccuracyFigures(model),
      features: buildFeatures(model),
    };
  });

  protected readonly imageModel = computed<ImageModelView | null>(() => {
    if (!this.captures.hasValue()) {
      return null;
    }
    const { candidates, brands } = this.captures.value();
    return buildImageModel(candidates.candidates, brands?.brands ?? []);
  });

  protected readonly workedExample = computed<WorkedExample | 'loading' | null>(() => {
    const current = this.view();
    const combinedScore = this.data.hasValue() ? this.data.value().combinedScore : null;
    if (current === null || current === 'untrained' || combinedScore === null) {
      return null;
    }
    const madeUp = current.steps.example;
    if (this.captures.error() !== undefined) {
      return madeUp;
    }
    if (!this.captures.hasValue()) {
      return 'loading';
    }
    return buildWorkedExample(this.captures.value().candidates.candidates, combinedScore) ?? madeUp;
  });

  protected readonly isImageModelUnavailable = computed(() => this.captures.error() !== undefined);
  protected readonly areAllFeaturesShown = signal(false);
}
