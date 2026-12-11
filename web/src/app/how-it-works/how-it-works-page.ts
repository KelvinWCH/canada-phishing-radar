import { ChangeDetectionStrategy, Component, DestroyRef, computed, inject } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { catchError, forkJoin, of } from 'rxjs';
import { FinePrint } from '../shared/components/fine-print/fine-print';
import { describeLiveStatus } from '../shared/components/live-stream-view';
import { LoadState } from '../shared/components/load-state/load-state';
import { PageHeader } from '../shared/components/page-header/page-header';
import { LiveActivityPoller } from '../shared/services/live-activity-poller.service';
import { SiteDataLoader } from '../shared/services/site-data-loader.service';
import { measureCertificateRate } from '../shared/views/certificate-rate-view';
import { AccuracyCard } from './accuracy-card/accuracy-card';
import { HOW_IT_WORKS_INTRO, buildHowItWorksView, describeLiveRate } from './how-it-works-view';
import { PipelineTour } from './pipeline-tour/pipeline-tour';
import { TrainingCard } from './training-card/training-card';

/**
 * How it works, short: the pipeline in five steps the reader moves through (the diagram, what each
 * step does and what happened there to one real suspected name), how often the name score is right,
 * what it learned from, and the small print.
 */
@Component({
  selector: 'app-how-it-works-page',
  imports: [AccuracyCard, FinePrint, LoadState, PageHeader, PipelineTour, TrainingCard],
  templateUrl: './how-it-works-page.html',
  styleUrl: './how-it-works-page.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class HowItWorksPage {
  private readonly loader = inject(SiteDataLoader);
  private readonly poller = inject(LiveActivityPoller);

  protected readonly data = rxResource({
    stream: () =>
      forkJoin({
        overview: this.loader.loadOverview(),
        candidates: this.loader.loadCandidates(),
        brands: this.loader.loadBrands().pipe(catchError(() => of(null))),
        pipelineHealth: this.loader.loadPipelineHealth().pipe(catchError(() => of(null))),
        model: this.loader.loadModel().pipe(catchError(() => of(null))),
        reviews: this.loader.loadReviews().pipe(catchError(() => of(null))),
      }),
  });

  protected readonly view = computed(() =>
    this.data.hasValue() ? buildHowItWorksView(this.data.value()) : null,
  );

  protected readonly intro = computed(() => this.view()?.intro ?? HOW_IT_WORKS_INTRO);

  private readonly liveRate = computed(() => {
    const { latest, hasPolled } = this.poller.state();
    if (
      latest === null ||
      describeLiveStatus(latest, hasPolled, this.poller.now()).kind !== 'live'
    ) {
      return null;
    }
    return describeLiveRate(measureCertificateRate(latest));
  });

  protected readonly captions = computed(() => {
    const view = this.view();
    if (view === null) {
      return null;
    }
    const liveRate = this.liveRate();
    return liveRate === null ? view.captions : { ...view.captions, certificates: liveRate };
  });

  constructor() {
    inject(DestroyRef).onDestroy(this.poller.watch());
  }
}
