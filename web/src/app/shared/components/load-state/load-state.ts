import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { SiteDataError } from '../../services/site-data-loader.service';

/** What a page shows while its data loads, or when the data can't be used. */
@Component({
  selector: 'app-load-state',
  templateUrl: './load-state.html',
  styleUrl: './load-state.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class LoadState {
  readonly error = input<unknown>(undefined);

  protected readonly message = computed(() => {
    const error = this.error();
    return error instanceof SiteDataError
      ? error.message
      : 'The published data could not be read. Try again shortly.';
  });
}
