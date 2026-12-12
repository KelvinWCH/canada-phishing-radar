import { ChangeDetectionStrategy, Component, DestroyRef, computed, inject } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { Tooltip } from 'primeng/tooltip';
import { forkJoin } from 'rxjs';
import { LoadState } from '../../shared/components/load-state/load-state';
import { StatusBadge } from '../status-badge/status-badge';
import { formatExactCount } from '../../shared/formats/number-format';
import { formatDateTime, formatTimeAgo } from '../../shared/formats/time-format';
import { Clock } from '../../shared/services/clock.service';
import { SiteDataLoader } from '../../shared/services/site-data-loader.service';
import { LiveActivityPoller } from '../../shared/services/live-activity-poller.service';
import { describeLiveStatus } from '../../shared/components/live-stream-view';
import { measureCertificateRate } from '../../shared/views/certificate-rate-view';
import {
  describeJobName,
  describeJobs,
  describeLastUpdate,
  describeMemory,
  describeStream,
  sortJobs,
} from './system-status-view';
import { JOB_STATE_PRESENTATION } from '../../shared/constants/contract-labels.constants';
import type { StatusPresentation } from '../../shared/models/contract-labels.models';

/**
 * Whether the radar is running, for the About page: the certificate stream, when the data was last
 * published, the memory in use on the machine it runs on, and the pipeline's jobs.
 */
@Component({
  selector: 'app-system-status',
  imports: [LoadState, StatusBadge, Tooltip],
  templateUrl: './system-status.html',
  styleUrl: './system-status.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SystemStatus {
  private readonly loader = inject(SiteDataLoader);
  private readonly clock = inject(Clock);
  private readonly poller = inject(LiveActivityPoller);

  protected readonly data = rxResource({
    stream: () =>
      forkJoin({
        health: this.loader.loadPipelineHealth(),
        manifest: this.loader.loadManifest(),
      }),
  });

  protected readonly view = computed(() => {
    if (!this.data.hasValue()) {
      return null;
    }
    const { health, manifest } = this.data.value();
    return {
      health,
      manifest,
      streamStatus: describeStream(health.certificate_stream),
      updateStatus: describeLastUpdate(manifest.generated_at, this.clock.now()),
      memory: describeMemory(health.device),
      jobs: describeJobs(health.jobs),
      jobList: sortJobs(health.jobs),
    };
  });

  /**
   * The stream's rate: while live.json is fresh, the average of its finished minutes, the figure
   * the map and How it works show; otherwise the rate at the last health check.
   */
  protected readonly streamRate = computed(() => {
    const current = this.view();
    if (current === null) {
      return null;
    }
    const { latest, hasPolled } = this.poller.state();
    const liveRate =
      latest !== null && describeLiveStatus(latest, hasPolled, this.poller.now()).kind === 'live'
        ? measureCertificateRate(latest)
        : null;
    if (latest !== null && liveRate !== null) {
      const minutes = latest.finished_minutes.length;
      return {
        rateText: formatExactCount(Math.round(liveRate)),
        status: LIVE_STREAM,
        line: `Average of the last ${minutes.toString()} minute${minutes === 1 ? '' : 's'}`,
      };
    }
    const health = current.health;
    const snapshot = health.certificate_stream;
    return {
      rateText:
        snapshot.certificates_per_minute === null
          ? null
          : formatExactCount(snapshot.certificates_per_minute),
      status: current.streamStatus,
      line:
        snapshot.last_certificate_at === null
          ? 'No certificate read yet'
          : `At the health check ${this.ago(health.generated_at)}`,
    };
  });

  protected readonly jobStates = JOB_STATE_PRESENTATION;
  protected readonly describeJobName = describeJobName;
  protected readonly formatDateTime = formatDateTime;

  protected ago(timestamp: string | null): string {
    return timestamp === null ? 'never' : formatTimeAgo(timestamp, this.clock.now());
  }

  constructor() {
    inject(DestroyRef).onDestroy(this.poller.watch());
  }
}

const LIVE_STREAM: StatusPresentation = { label: 'Live', tone: 'good', icon: 'pi pi-check-circle' };
