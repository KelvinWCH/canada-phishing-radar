import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { formatDateTime } from '../../formats/time-format';
import { SiteBuildSettings } from '../../services/site-build-settings.service';
import { SuspectedText } from '../suspected-text/suspected-text';

const SCREENSHOT_PATH_PATTERN = /^screenshots\/[A-Za-z0-9_-]{1,64}\.(?:png|webp)$/;

/** The screenshot's address in our own data folder, or null. */
export function screenshotSource(path: string | null, dataUrl: string): string | null {
  return path !== null && SCREENSHOT_PATH_PATTERN.test(path) ? `${dataUrl}${path}` : null;
}

/**
 * The only image the site loads from data: a sandbox capture from our own `screenshots/` folder.
 */
@Component({
  selector: 'app-sandbox-screenshot',
  imports: [SuspectedText],
  templateUrl: './sandbox-screenshot.html',
  styleUrl: './sandbox-screenshot.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SandboxScreenshot {
  readonly path = input.required<string | null>();
  readonly capturedAt = input<string | null>(null);
  readonly isMuted = input(false);
  readonly displayHost = input<string | null>(null);

  private readonly dataUrl = inject(SiteBuildSettings).dataUrl;

  protected readonly source = computed(() => screenshotSource(this.path(), this.dataUrl));
  protected readonly formatDateTime = formatDateTime;
}
