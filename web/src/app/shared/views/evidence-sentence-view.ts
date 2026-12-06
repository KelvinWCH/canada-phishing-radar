import type { CandidateRecord } from '../models/site-data.models';
import { formatDaysAgoInWords, formatTimeAgoInWords } from '../formats/time-format';
import {
  DEFAULT_PAGE_KIND_IN_WORDS,
  SITE_BUILDER_LABELS,
} from '../constants/contract-labels.constants';
import { isInstantRedirectToBrand } from './page-visit-view';

const PART_SEPARATOR = ', ';

function describeRegistration(candidate: CandidateRecord, reference: string): string | null {
  const registration = candidate.registration;
  if (registration?.registered_on) {
    return `registered ${formatDaysAgoInWords(registration.registered_on, reference)}`;
  }
  if (registration?.age_days !== null && registration?.age_days !== undefined) {
    const ageDays = registration.age_days;
    return ageDays === 0
      ? 'registered today'
      : `registered ${ageDays.toString()} day${ageDays === 1 ? '' : 's'} ago`;
  }
  return null;
}

function describeCertificate(candidate: CandidateRecord, reference: string): string | null {
  const notBefore = candidate.certificate?.not_before ?? null;
  return notBefore === null
    ? null
    : `certificate issued ${formatTimeAgoInWords(notBefore, reference)}`;
}

function describePage(candidate: CandidateRecord, visualBrandName: string | null): string | null {
  const page = candidate.page;
  if (page === null) {
    return null;
  }
  const destinationKind = page.destination?.kind ?? null;
  if (destinationKind === 'brand_site') {
    return isInstantRedirectToBrand(page.redirects)
      ? 'the server sent it straight on to the brand’s own site'
      : 'captured page led on to the brand’s own site';
  }
  const defaultPage = page.default_page ?? null;
  if (defaultPage !== null) {
    const what = DEFAULT_PAGE_KIND_IN_WORDS[defaultPage.kind];
    if (destinationKind === 'other_site') {
      return `captured page led on to ${what}`;
    }
    return defaultPage.from_screenshot === true
      ? `captured page looks like ${what}`
      : `captured page is ${what}`;
  }
  if (destinationKind === 'other_site') {
    return 'captured page led on to another site';
  }
  const facts: string[] = [];
  if (page.has_login_form !== null) {
    facts.push(page.has_login_form ? 'has a sign-in form' : 'has no sign-in form');
  }
  if (page.brand_match !== null && visualBrandName !== null) {
    facts.push(`looks like ${visualBrandName}`);
  }
  const [builder] = page.site_builders ?? [];
  if (builder !== undefined) {
    facts.push(`was made with ${SITE_BUILDER_LABELS[builder.builder]}`);
  }
  return facts.length === 0 ? null : `captured page ${facts.join(' and ')}`;
}

/**
 * The sentence, such as "Registered 9 days ago · certificate issued 2 days ago · captured page has
 * a sign-in form", or null when we know none of these facts.
 */
export function buildEvidenceSentence(input: {
  readonly candidate: CandidateRecord;
  readonly visualBrandName: string | null;
  readonly reference: string;
}): string | null {
  const parts = [
    describeRegistration(input.candidate, input.reference),
    describeCertificate(input.candidate, input.reference),
    describePage(input.candidate, input.visualBrandName),
  ].filter((part): part is string => part !== null);
  if (parts.length === 0) {
    return null;
  }
  const sentence = parts.join(PART_SEPARATOR);
  return sentence.charAt(0).toUpperCase() + sentence.slice(1);
}
