import type { CandidateRecord } from '../shared/models/site-data.models';
import { formatCount } from '../shared/formats/number-format';
import { formatDate, formatDateTime } from '../shared/formats/time-format';
import type {
  EvidenceFactRow,
  EvidenceFactKind,
  EvidenceFactsView,
} from './models/evidence-facts-view.models';
import type { SharedEvidenceLink } from '../shared/models/candidate-detail-view.models';
import type { SharedFact } from '../shared/models/shared-evidence.models';
import type { ScreenshotMatch } from '../shared/models/visual-check-view.models';
import {
  PAGE_DESTINATION_KIND_LABELS,
  SIGHTING_SOURCE_LABELS,
  SITE_BUILDER_CLUE_LABELS,
  SITE_BUILDER_KIND_LABELS,
} from '../shared/constants/contract-labels.constants';
import {
  describeDefaultPage,
  describeRedirects,
  describeSiteBuilderNames,
} from '../shared/views/page-visit-view';

const SEPARATOR = ' · ';

const LOOKUP_NAMES: Readonly<Record<'registration' | 'certificate' | 'hosting' | 'page', string>> =
  {
    registration: 'registration record',
    certificate: 'certificate',
    hosting: 'hosting record',
    page: 'page capture',
  };

function join(parts: readonly (string | null)[]): string | null {
  const known = parts.filter((part): part is string => part !== null && part !== '');
  return known.length === 0 ? null : known.join(SEPARATOR);
}

function split(
  parts: readonly (string | null)[],
): { readonly value: string; readonly detail: string | null } | null {
  const known = parts.filter((part): part is string => part !== null && part !== '');
  const [value, ...rest] = known;
  return value === undefined ? null : { value, detail: join(rest) };
}

function plural(count: number, singular: string, pluralForm: string): string {
  return `${formatCount(count)} ${count === 1 ? singular : pluralForm}`;
}

function describeRegistration(candidate: CandidateRecord): EvidenceFactRow | null {
  const registration = candidate.registration;
  if (registration === null) {
    return null;
  }
  const date = registration.registered_on === null ? null : formatDate(registration.registered_on);
  const age =
    registration.age_days === null ? null : `${plural(registration.age_days, 'day', 'days')} old`;
  const facts = split([join([date, age]), registration.registrar]);
  return facts === null
    ? null
    : {
        kind: 'registration',
        label: 'Registered',
        icon: 'pi pi-id-card',
        ...facts,
        shared: null,
        sharedFact: null,
        isValueSuspected: false,
      };
}

function describeCertificate(candidate: CandidateRecord): EvidenceFactRow | null {
  const certificate = candidate.certificate;
  if (certificate === null) {
    return null;
  }
  const facts = split([
    certificate.issuer,
    join([
      certificate.not_before === null ? null : `Valid from ${formatDate(certificate.not_before)}`,
      certificate.san_count === null ? null : plural(certificate.san_count, 'name', 'names'),
    ]),
  ]);
  return facts === null
    ? null
    : {
        kind: 'certificate',
        label: 'Certificate',
        icon: 'pi pi-lock',
        ...facts,
        shared: null,
        sharedFact: null,
        isValueSuspected: false,
      };
}

function describeHosting(candidate: CandidateRecord): EvidenceFactRow | null {
  const hosting = candidate.hosting;
  if (hosting === null) {
    return null;
  }
  const facts = split([
    hosting.asn_name,
    join([hosting.asn === null ? null : `AS${hosting.asn.toString()}`, hosting.country]),
  ]);
  return facts === null
    ? null
    : {
        kind: 'hosting',
        label: 'Hosting',
        icon: 'pi pi-server',
        ...facts,
        shared: null,
        sharedFact: null,
        isValueSuspected: false,
      };
}

function describePage(
  candidate: CandidateRecord,
  screenshotMatch: ScreenshotMatch | null,
): EvidenceFactRow | null {
  const page = candidate.page;
  if (page === null) {
    return null;
  }
  const form =
    page.has_login_form === null
      ? null
      : page.has_login_form
        ? 'Has a sign-in form'
        : 'No sign-in form';
  const looksLike =
    screenshotMatch === null
      ? null
      : `Screenshot looks like ${screenshotMatch.brandName} (${screenshotMatch.similarityText})`;
  const defaultPage =
    page.default_page === null || page.default_page === undefined
      ? null
      : describeDefaultPage(page.default_page);
  const facts = split([
    page.title === null ? null : `“${page.title}”`,
    defaultPage,
    form,
    looksLike,
  ]);
  return facts === null
    ? null
    : {
        kind: 'page',
        label: 'Page',
        icon: 'pi pi-window-maximize',
        ...facts,
        shared: null,
        sharedFact: null,
        isValueSuspected: false,
      };
}

function describeBuilders(candidate: CandidateRecord): EvidenceFactRow | null {
  const builders = candidate.page?.site_builders;
  const names = describeSiteBuilderNames(builders);
  const [first] = builders ?? [];
  if (names === null || builders === undefined || first === undefined) {
    return null;
  }
  const kinds = [...new Set(builders.map((facts) => SITE_BUILDER_KIND_LABELS[facts.kind]))];
  return {
    kind: 'builder',
    label: 'Built with',
    icon: 'pi pi-wrench',
    value: names,
    detail:
      builders.length === 1
        ? `${SITE_BUILDER_KIND_LABELS[first.kind]}, from ${SITE_BUILDER_CLUE_LABELS[first.clue]}`
        : kinds.join(SEPARATOR),
    shared: null,
    sharedFact: null,
    isValueSuspected: false,
  };
}

function describeDestination(candidate: CandidateRecord): EvidenceFactRow | null {
  const destination = candidate.page?.destination ?? null;
  if (destination === null) {
    return null;
  }
  const isOwnSite = destination.kind === 'own_site';
  return {
    kind: 'destination',
    label: 'Final page',
    icon: 'pi pi-directions',
    value: isOwnSite ? PAGE_DESTINATION_KIND_LABELS.own_site : destination.display_host,
    isValueSuspected: !isOwnSite,
    detail: join([
      isOwnSite ? null : PAGE_DESTINATION_KIND_LABELS[destination.kind],
      describeRedirects(candidate.page?.redirects),
    ]),
    shared: null,
    sharedFact: null,
  };
}

function describeSightings(candidate: CandidateRecord): EvidenceFactRow {
  const sources = candidate.sources.map((source) => SIGHTING_SOURCE_LABELS[source]).join(', ');
  const isOnce = candidate.first_seen_at === candidate.last_seen_at;
  return {
    kind: 'sightings',
    label: 'Seen',
    icon: 'pi pi-eye',
    value: `${plural(candidate.sighting_count, 'time', 'times')}, first ${formatDateTime(candidate.first_seen_at)}`,
    detail: join([sources, isOnce ? null : `last ${formatDateTime(candidate.last_seen_at)}`]),
    shared: null,
    sharedFact: null,
    isValueSuspected: false,
  };
}

function describeReports(candidate: CandidateRecord): EvidenceFactRow | null {
  if (candidate.reported_url_count === 0) {
    return null;
  }
  return {
    kind: 'reports',
    label: 'Reported',
    icon: 'pi pi-flag',
    value: `${plural(candidate.reported_url_count, 'URL', 'URLs')} in phishing feeds`,
    detail: null,
    shared: null,
    sharedFact: null,
    isValueSuspected: false,
  };
}

const SHARED_FACT_BY_KIND: Readonly<Partial<Record<EvidenceFactKind, SharedFact>>> = {
  registration: 'registrar',
  hosting: 'asn',
  page: 'page_title',
};

export function buildEvidenceFacts(input: {
  readonly candidate: CandidateRecord;
  readonly sharedLinks: Readonly<Record<SharedFact, SharedEvidenceLink | null>>;
  readonly screenshotMatch: ScreenshotMatch | null;
}): EvidenceFactsView {
  const { candidate, sharedLinks } = input;
  const lookups = {
    registration: describeRegistration(candidate),
    certificate: describeCertificate(candidate),
    hosting: describeHosting(candidate),
    page: describePage(candidate, input.screenshotMatch),
  };
  const destination = describeDestination(candidate);
  const rows = [
    lookups.registration,
    lookups.certificate,
    lookups.hosting,
    lookups.page,
    describeBuilders(candidate),
    destination,
    describeSightings(candidate),
    describeReports(candidate),
  ]
    .filter((row): row is EvidenceFactRow => row !== null)
    .map((row) => {
      const sharedFact = SHARED_FACT_BY_KIND[row.kind];
      return sharedFact === undefined
        ? row
        : { ...row, shared: sharedLinks[sharedFact], sharedFact };
    });
  const missing = (Object.keys(LOOKUP_NAMES) as (keyof typeof LOOKUP_NAMES)[])
    .filter((kind) => lookups[kind] === null && (kind !== 'page' || destination === null))
    .map((kind) => LOOKUP_NAMES[kind]);
  return {
    rows,
    missingText: missing.length === 0 ? null : `Not found yet: ${missing.join(', ')}`,
  };
}
