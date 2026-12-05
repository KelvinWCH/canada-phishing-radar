import type { PageDestinationKind, SiteBuilder, SiteBuilderKind } from './site-data.models';

/** One redirect on the way to a captured page, as the page capture panel lists it. */
export interface RedirectRow {
  readonly position: number;
  readonly displayHost: string;
  readonly kind: PageDestinationKind;
  readonly kindLabel: string;
  readonly howText: string;
}

/** One site builder a captured page was made with. */
export interface SiteBuilderRow {
  readonly builder: SiteBuilder;
  readonly kind: SiteBuilderKind;
  readonly name: string;
  readonly kindLabel: string;
  readonly clueText: string;
}
