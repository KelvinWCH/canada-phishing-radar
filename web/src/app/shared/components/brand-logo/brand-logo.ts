import { ChangeDetectionStrategy, Component, input } from '@angular/core';

/**
 * A brand's logo, from the icons bundled in public/brand-logos (each brand's own site icon, or a
 * public-domain logo from Wikimedia Commons where its site refused automated requests), or
 * `fallback` (its monogram) for a brand without one.
 */
@Component({
  selector: 'app-brand-logo',
  templateUrl: './brand-logo.html',
  styleUrl: './brand-logo.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { 'aria-hidden': 'true' },
})
export class BrandLogo {
  readonly brandId = input.required<string>();
  readonly fallback = input('');
}
