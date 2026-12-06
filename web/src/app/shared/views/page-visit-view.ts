import type {
  DefaultPageFacts,
  RedirectStepFacts,
  SiteBuilderFacts,
} from '../models/site-data.models';
import type { RedirectRow, SiteBuilderRow } from '../models/page-visit-view.models';
import { formatCount } from '../formats/number-format';
import {
  DEFAULT_PAGE_KIND_LABELS,
  PAGE_DESTINATION_KIND_LABELS,
  REDIRECT_METHOD_LABELS,
  SITE_BUILDER_CLUE_LABELS,
  SITE_BUILDER_KIND_LABELS,
  SITE_BUILDER_LABELS,
} from '../constants/contract-labels.constants';

type Redirects = readonly RedirectStepFacts[] | null | undefined;

/**
 * Whether the servers sent the browser to the brand's own site before any page loaded: every step
 * up to the first that reached the brand's site was a server redirect.
 */
export function isInstantRedirectToBrand(redirects: Redirects): boolean {
  if (redirects === null || redirects === undefined) {
    return false;
  }
  const brandIndex = redirects.findIndex((step) => step.kind === 'brand_site');
  return (
    brandIndex >= 0 && redirects.slice(0, brandIndex + 1).every((step) => step.method === 'http')
  );
}

/**
 * "Server default page (nginx)", or the kind alone when we don't know whose page it is, and "by its
 * screenshot" after it when the brand matcher told it from the screenshot because the title didn't.
 */
export function describeDefaultPage(defaultPage: DefaultPageFacts): string {
  const label = DEFAULT_PAGE_KIND_LABELS[defaultPage.kind];
  const named =
    defaultPage.product_name === null ? label : `${label} (${defaultPage.product_name})`;
  return defaultPage.from_screenshot === true ? `${named}, by its screenshot` : named;
}

function describeStatus(step: RedirectStepFacts): string {
  return step.http_status === null ? '' : ` (${step.http_status.toString()})`;
}

function describeStepBriefly(step: RedirectStepFacts): string {
  return step.method === 'http' && step.http_status !== null
    ? `server ${step.http_status.toString()}`
    : step.method === 'http'
      ? 'server'
      : 'page';
}

/**
 * How the browser got to the page, in a few words: "No redirect", "Server redirect (301)", "3
 * redirects: server 301, server 302, page", or the instant redirect to the brand; null when the
 * capture didn't record it.
 */
export function describeRedirects(redirects: Redirects): string | null {
  if (redirects === null || redirects === undefined) {
    return null;
  }
  const [first] = redirects;
  if (first === undefined) {
    return 'No redirect';
  }
  if (isInstantRedirectToBrand(redirects)) {
    return `Instant redirect: the server sent it on before any page loaded${describeStatus(first)}`;
  }
  if (redirects.length === 1) {
    return `${REDIRECT_METHOD_LABELS[first.method]}${describeStatus(first)}`;
  }
  const steps = redirects.map(describeStepBriefly).join(', ');
  return `${formatCount(redirects.length)} redirects: ${steps}`;
}

/** Each step as the page capture panel lists it, first step first. */
export function buildRedirectRows(redirects: readonly RedirectStepFacts[]): RedirectRow[] {
  return redirects.map((step, index) => ({
    position: index + 1,
    displayHost: step.display_host,
    kind: step.kind,
    kindLabel: PAGE_DESTINATION_KIND_LABELS[step.kind],
    howText: `${REDIRECT_METHOD_LABELS[step.method]}${describeStatus(step)}`,
  }));
}

/** Each builder with what sort of maker it is and what showed it. */
export function buildSiteBuilderRows(builders: readonly SiteBuilderFacts[]): SiteBuilderRow[] {
  return builders.map((facts) => ({
    builder: facts.builder,
    kind: facts.kind,
    name: SITE_BUILDER_LABELS[facts.builder],
    kindLabel: SITE_BUILDER_KIND_LABELS[facts.kind],
    clueText: `from ${SITE_BUILDER_CLUE_LABELS[facts.clue]}`,
  }));
}

/** The builders' names, such as "Lovable" or "WordPress, Tilda"; null when there are none. */
export function describeSiteBuilderNames(
  builders: readonly SiteBuilderFacts[] | undefined,
): string | null {
  if (builders === undefined || builders.length === 0) {
    return null;
  }
  return builders.map((facts) => SITE_BUILDER_LABELS[facts.builder]).join(', ');
}
