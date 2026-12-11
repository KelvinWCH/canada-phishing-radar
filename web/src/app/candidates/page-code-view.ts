import type {
  PageCodeFacts,
  PageCodeSign,
  PageFacts,
  PageSiteFacts,
} from '../shared/models/site-data.models';
import { formatCount } from '../shared/formats/number-format';
import type {
  PageSiteRow,
  PageCodeSignRow,
  PageCodeState,
  PageCodeView,
  PageCodeFindingsView,
} from './models/page-code-view.models';
import {
  PAGE_CODE_SIGNS,
  PAGE_CODE_SIGN_DESCRIPTIONS,
  PAGE_CODE_SIGN_ICONS,
  PAGE_CODE_SIGN_LABELS,
  PAGE_DESTINATION_KIND_LABELS,
} from '../shared/constants/contract-labels.constants';
import {
  buildRedirectRows,
  buildSiteBuilderRows,
  describeRedirects,
} from '../shared/views/page-visit-view';

const NOT_SEEN_ICON = 'pi pi-minus';

/**
 * Whether the page capture panel has code findings to show: only for a page our sandbox captured.
 */
export function hasPageCodeFindings(page: PageFacts | null): page is PageFacts {
  return (
    page !== null &&
    (page.code !== null || page.form_targets.length > 0 || (page.redirects ?? null) !== null)
  );
}

export function buildPageSiteRows(sites: readonly PageSiteFacts[]): PageSiteRow[] {
  return sites.map((site) => ({
    kind: site.kind,
    displayHost: site.display_host,
    kindLabel: PAGE_DESTINATION_KIND_LABELS[site.kind],
  }));
}

function buildSignRows(seenSigns: readonly PageCodeSign[]): PageCodeSignRow[] {
  const seen = new Set(seenSigns);
  const toRow = (sign: PageCodeSign): PageCodeSignRow => {
    const isSeen = seen.has(sign);
    return {
      sign,
      state: isSeen ? 'seen' : 'not_seen',
      label: PAGE_CODE_SIGN_LABELS[sign],
      description: isSeen ? PAGE_CODE_SIGN_DESCRIPTIONS[sign] : null,
      icon: isSeen ? PAGE_CODE_SIGN_ICONS[sign] : NOT_SEEN_ICON,
    };
  };
  return [
    ...PAGE_CODE_SIGNS.filter((sign) => seen.has(sign)).map(toRow),
    ...PAGE_CODE_SIGNS.filter((sign) => !seen.has(sign)).map(toRow),
  ];
}

function describeSeenCount(seenCount: number): string {
  const total = formatCount(PAGE_CODE_SIGNS.length);
  return seenCount === 0 ? `None of ${total} seen` : `${formatCount(seenCount)} of ${total} seen`;
}

function findState(code: PageCodeFacts | null): PageCodeState {
  if (code === null) {
    return 'not_recorded';
  }
  return code.signs === null ? 'html_not_read' : 'recorded';
}

const UNREAD_TEXT: Readonly<Record<Exclude<PageCodeState, 'recorded'>, string>> = {
  html_not_read: 'Not read: the capture ran out of time before the page’s HTML.',
  not_recorded: 'Not recorded: the sandbox didn’t read page code yet when it made this capture.',
};

/** What the sandbox found in the page's code, or why there is nothing to list. */
export function buildPageCodeView(code: PageCodeFacts | null): PageCodeView {
  const state = findState(code);
  const seenSigns = code?.signs ?? null;
  const loadedFrom = buildPageSiteRows(code?.loaded_from ?? []);
  const moreCount = Math.max(0, (code?.loaded_from_count ?? 0) - loadedFrom.length);
  return {
    state,
    signs: seenSigns === null ? [] : buildSignRows(seenSigns),
    seenCountText:
      seenSigns === null
        ? null
        : describeSeenCount(PAGE_CODE_SIGNS.filter((sign) => seenSigns.includes(sign)).length),
    unreadText: state === 'recorded' ? null : UNREAD_TEXT[state],
    loadedFrom,
    moreLoadedFromText: moreCount > 0 ? `and ${formatCount(moreCount)} more` : null,
    isLoadedFromShown: loadedFrom.length > 0 || state === 'recorded',
  };
}

export function buildPageCodeFindingsView(page: PageFacts): PageCodeFindingsView {
  return {
    formTargets: buildPageSiteRows(page.form_targets),
    code: buildPageCodeView(page.code),
    builders: buildSiteBuilderRows(page.site_builders ?? []),
    redirects: buildRedirectRows(page.redirects ?? []),
    redirectSummary: describeRedirects(page.redirects),
  };
}
