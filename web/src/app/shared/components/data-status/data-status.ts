import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { Tooltip } from 'primeng/tooltip';
import { Clock } from '../../services/clock.service';
import { SiteDataLoader } from '../../services/site-data-loader.service';
import { describeDataStatus } from './data-status-view';

/**
 * How fresh the published data is (paused once live data is an hour old), and whether it is the
 * demo.
 */
@Component({
  selector: 'app-data-status',
  imports: [Tooltip],
  templateUrl: './data-status.html',
  styleUrl: './data-status.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class DataStatus {
  readonly isInline = input(false);

  private readonly loader = inject(SiteDataLoader);
  private readonly clock = inject(Clock);

  protected readonly manifest = rxResource({ stream: () => this.loader.loadManifest() });
  protected readonly status = computed(() =>
    this.manifest.hasValue() ? describeDataStatus(this.manifest.value(), this.clock.now()) : null,
  );
}
