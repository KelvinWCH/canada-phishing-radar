import type { PageCodeSign, PageDestinationKind } from '../../shared/models/site-data.models';
import type { RedirectRow, SiteBuilderRow } from '../../shared/models/page-visit-view.models';
/** A site the page's forms send to or it loaded files from: its host, defanged, and whose it is. */
export interface PageSiteRow {
  readonly kind: PageDestinationKind;
  readonly displayHost: string;
  readonly kindLabel: string;
}

export interface PageCodeSignRow {
  readonly sign: PageCodeSign;
  readonly state: PageCodeSignState;
  readonly label: string;
  readonly description: string | null;
  readonly icon: string;
}

export interface PageCodeView {
  readonly state: PageCodeState;
  readonly signs: readonly PageCodeSignRow[];
  readonly seenCountText: string | null;
  readonly unreadText: string | null;
  readonly loadedFrom: readonly PageSiteRow[];
  readonly moreLoadedFromText: string | null;
  readonly isLoadedFromShown: boolean;
}

export interface PageCodeFindingsView {
  readonly formTargets: readonly PageSiteRow[];
  readonly code: PageCodeView;
  readonly builders: readonly SiteBuilderRow[];
  readonly redirects: readonly RedirectRow[];
  readonly redirectSummary: string | null;
}

export type PageCodeSignState = 'seen' | 'not_seen';
export type PageCodeState = 'recorded' | 'html_not_read' | 'not_recorded';
