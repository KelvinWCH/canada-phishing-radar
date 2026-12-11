import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { catchError, of } from 'rxjs';
import { SiteDataLoader } from '../../shared/services/site-data-loader.service';
import { describeShape } from './model-shape-notice-view';

/**
 * One line on a candidate page when the name has more labels than almost any legitimate name the
 * model was tested on.
 */
@Component({
  selector: 'app-model-shape-notice',
  templateUrl: './model-shape-notice.html',
  styleUrl: './model-shape-notice.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ModelShapeNotice {
  readonly displayDomainName = input.required<string>();

  private readonly loader = inject(SiteDataLoader);

  private readonly insights = rxResource({
    stream: () => this.loader.loadModelInsights().pipe(catchError(() => of(null))),
  });

  protected readonly notice = computed(() => {
    const insights = this.insights.hasValue() ? this.insights.value() : null;
    return describeShape(
      this.displayDomainName(),
      insights?.test_split.legitimate_label_count_limit ?? null,
    );
  });
}
