import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { toSafeLink } from './safe-link';
import type { ExternalLinkAppearance, ExternalLinkKind } from '../../models/safe-link.models';

/** The only place the site links outside itself. */
@Component({
  selector: 'app-external-link',
  templateUrl: './external-link.html',
  styleUrl: './external-link.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ExternalLink {
  readonly url = input.required<string | null>();
  readonly kind = input.required<ExternalLinkKind>();
  readonly label = input.required<string>();
  readonly appearance = input<ExternalLinkAppearance>('text');
  readonly icon = input<string | null>(null);

  protected readonly safeUrl = computed(() => toSafeLink(this.kind(), this.url()));
}
