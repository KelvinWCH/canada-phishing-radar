import { ChangeDetectionStrategy, Component, computed, inject } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { Tooltip } from 'primeng/tooltip';
import { ExternalLink } from '../shared/components/external-link/external-link';
import { PageHeader } from '../shared/components/page-header/page-header';
import { SiteDataLoader } from '../shared/services/site-data-loader.service';
import { SiteBuildSettings } from '../shared/services/site-build-settings.service';
import { Clock } from '../shared/services/clock.service';
import { formatDateTime, formatTimeAgo } from '../shared/formats/time-format';
import { describeJobs } from './system-status/system-status-view';
import {
  AUTHOR_PROFILE_URL,
  PROJECT_REPOSITORY_URL,
} from '../shared/constants/safe-link.constants';
import { buildStampText } from './about-view';
import { SystemStatus } from './system-status/system-status';

/**
 * What the site is for and whether it is running: who made it, where its code and data come from, what
 * "suspected" means, the radar's status and the machine it runs on, and which build this is.
 */
@Component({
  selector: 'app-about-page',
  imports: [ExternalLink, PageHeader, SystemStatus, Tooltip],
  templateUrl: './about-page.html',
  styleUrl: './about-page.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class AboutPage {
  private readonly loader = inject(SiteDataLoader);
  private readonly buildSettings = inject(SiteBuildSettings);
  private readonly clock = inject(Clock);

  protected readonly manifest = rxResource({ stream: () => this.loader.loadManifest() });
  private readonly health = rxResource({ stream: () => this.loader.loadPipelineHealth() });
  protected readonly statusSummary = computed(() => {
    if (!this.health.hasValue()) {
      return null;
    }
    const { jobs, generated_at: checkedAt } = this.health.value();
    return {
      jobs: describeJobs(jobs),
      checkedAgoText: formatTimeAgo(checkedAt, this.clock.now()),
      checkedAtText: formatDateTime(checkedAt),
    };
  });
  protected readonly contact = this.buildSettings.contact;
  protected readonly repositoryUrl = PROJECT_REPOSITORY_URL;
  protected readonly authorUrl = AUTHOR_PROFILE_URL;
  protected readonly buildStamp = buildStampText(
    this.buildSettings.buildId,
    this.buildSettings.builtAt,
  );
}
