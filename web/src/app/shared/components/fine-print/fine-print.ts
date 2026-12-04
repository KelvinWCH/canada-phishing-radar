import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { rxResource } from '@angular/core/rxjs-interop';
import { catchError, of } from 'rxjs';
import { ExternalLink } from '../external-link/external-link';
import { SiteBuildSettings } from '../../services/site-build-settings.service';
import { SiteDataLoader } from '../../services/site-data-loader.service';

/**
 * The small print under a page: every name is suspected, the project stands alone, where to send a
 * correction, and the public sources the data comes from with their licences.
 */
@Component({
  selector: 'app-fine-print',
  imports: [ExternalLink],
  templateUrl: './fine-print.html',
  styleUrl: './fine-print.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class FinePrint {
  private readonly loader = inject(SiteDataLoader);

  protected readonly manifest = rxResource({
    stream: () => this.loader.loadManifest().pipe(catchError(() => of(null))),
  });
  protected readonly contact = inject(SiteBuildSettings).contact;
}
