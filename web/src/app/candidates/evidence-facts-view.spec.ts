import { describe, expect, it } from 'vitest';
import type { CandidateRecord, PageDestinationFacts } from '../shared/models/site-data.models';
import { formatDateTime } from '../shared/formats/time-format';
import { buildCandidateRecord } from '../shared/testing/candidate-records';
import { buildEvidenceFacts } from './evidence-facts-view';
import type { EvidenceFactsView } from './models/evidence-facts-view.models';
import type { SharedEvidenceLink } from '../shared/models/candidate-detail-view.models';

const NO_SHARED_LINKS = { asn: null, registrar: null, page_title: null };

describe('buildEvidenceFacts', () => {
  it('lists only the sightings, and names every lookup with no record, when nothing is known', () => {
    const view = buildEvidenceFacts({
      candidate: buildCandidateRecord(),
      sharedLinks: NO_SHARED_LINKS,
      screenshotMatch: null,
    });

    expect(view.rows.map((row) => row.kind)).toEqual(['sightings']);
    expect(view.missingText).toBe(
      'Not found yet: registration record, certificate, hosting record, page capture',
    );
  });

  it('says when a name was registered, how old it is and who registered it', () => {
    const candidate = buildCandidateRecord({
      registration: {
        registered_on: '2026-11-10',
        age_days: 31,
        registrar: 'Example Registrar, Inc.',
      },
    });

    const [row] = buildEvidenceFacts({
      candidate,
      sharedLinks: NO_SHARED_LINKS,
      screenshotMatch: null,
    }).rows;

    expect(row).toMatchObject({
      kind: 'registration',
      value: 'Nov 10, 2026 · 31 days old',
      detail: 'Example Registrar, Inc.',
    });
  });

  it('leaves out unknown parts instead of saying "Unknown", and drops a record with none known', () => {
    const candidate = buildCandidateRecord({
      registration: { registered_on: null, age_days: null, registrar: 'Example Registrar' },
      hosting: { asn: null, asn_name: null, country: null },
      certificate: { issuer: null, not_before: '2026-12-10T14:16:18Z', san_count: 1 },
    });

    const view = buildEvidenceFacts({
      candidate,
      sharedLinks: NO_SHARED_LINKS,
      screenshotMatch: null,
    });

    expect(view.rows.map((row) => [row.kind, row.value, row.detail])).toEqual([
      ['registration', 'Example Registrar', null],
      ['certificate', 'Valid from Dec 10, 2026 · 1 name', null],
      ['sightings', expect.any(String), expect.any(String)],
    ]);
    expect(view.missingText).toBe('Not found yet: hosting record, page capture');
    expect(JSON.stringify(view)).not.toContain('Unknown');
  });

  it('gives the hosting operator first, then its network and country', () => {
    const candidate = buildCandidateRecord({
      hosting: { asn: 64500, asn_name: 'Example Hosting', country: 'CA' },
    });

    const row = buildEvidenceFacts({
      candidate,
      sharedLinks: NO_SHARED_LINKS,
      screenshotMatch: null,
    }).rows.find((fact) => fact.kind === 'hosting');

    expect(row).toMatchObject({ value: 'Example Hosting', detail: 'AS64500 · CA' });
  });

  it('quotes the page title and says whether the page has a sign-in form', () => {
    const candidate = buildCandidateRecord({
      page: {
        title: 'Sign in',
        has_login_form: true,
        destination: null,
        form_targets: [],
        code: null,
        brand_match: null,
        screenshot: null,
        captured_at: null,
        urlscan_result_url: null,
      },
    });

    const row = buildEvidenceFacts({
      candidate,
      sharedLinks: NO_SHARED_LINKS,
      screenshotMatch: null,
    }).rows.find((fact) => fact.kind === 'page');

    expect(row).toMatchObject({ value: '“Sign in”', detail: 'Has a sign-in form' });
  });

  it('says which brand the screenshot looks like only when the matcher found one', () => {
    const page = {
      title: null,
      has_login_form: null,
      destination: null,
      form_targets: [],
      code: null,
      brand_match: { brand_id: 'polarpay', similarity: 0.87 },
      screenshot: 'screenshots/0123456789abcdef.png',
      captured_at: null,
      urlscan_result_url: null,
    };
    const matched = buildCandidateRecord({ page });
    const unmatched = buildCandidateRecord({
      page: { ...page, title: 'Sign in', brand_match: null },
    });

    const matchedRow = buildEvidenceFacts({
      candidate: matched,
      sharedLinks: NO_SHARED_LINKS,
      screenshotMatch: { brandName: 'PolarPay', similarityText: '87.0%' },
    }).rows.find((fact) => fact.kind === 'page');
    const unmatchedRow = buildEvidenceFacts({
      candidate: unmatched,
      sharedLinks: NO_SHARED_LINKS,
      screenshotMatch: null,
    }).rows.find((fact) => fact.kind === 'page');

    expect(matchedRow).toMatchObject({
      value: 'Screenshot looks like PolarPay (87.0%)',
      detail: null,
    });
    expect(unmatchedRow).toMatchObject({ value: '“Sign in”', detail: null });
  });

  it('names the default page a page is, after its title', () => {
    const candidate = buildCandidateRecord({
      page: {
        title: 'Welcome to nginx!',
        has_login_form: false,
        destination: null,
        form_targets: [],
        code: null,
        brand_match: null,
        screenshot: null,
        captured_at: null,
        urlscan_result_url: null,
        default_page: { kind: 'server_default', product_name: 'nginx' },
      },
    });

    const row = buildEvidenceFacts({
      candidate,
      sharedLinks: NO_SHARED_LINKS,
      screenshotMatch: null,
    }).rows.find((fact) => fact.kind === 'page');

    expect(row).toMatchObject({
      value: '“Welcome to nginx!”',
      detail: 'Server default page (nginx) · No sign-in form',
    });
  });

  it('says what the page was built with, after the page and before where it ended', () => {
    const page = {
      title: 'Sign in',
      has_login_form: true,
      destination: { kind: 'own_site', display_host: 'polarpay-login[.]test' } as const,
      form_targets: [],
      code: null,
      brand_match: null,
      screenshot: null,
      captured_at: null,
      urlscan_result_url: null,
    };
    const readRows = (
      builders: NonNullable<CandidateRecord['page']>['site_builders'],
    ): EvidenceFactsView['rows'] =>
      buildEvidenceFacts({
        candidate: buildCandidateRecord({ page: { ...page, site_builders: builders } }),
        sharedLinks: NO_SHARED_LINKS,
        screenshotMatch: null,
      }).rows;

    const one = readRows([{ builder: 'lovable', kind: 'app_builder', clue: 'page_code' }]);
    const two = readRows([
      { builder: 'v0', kind: 'app_builder', clue: 'title' },
      { builder: 'wordpress', kind: 'site_builder', clue: 'loaded_files' },
    ]);

    expect(one.map((row) => row.kind)).toEqual(['page', 'builder', 'destination', 'sightings']);
    expect(one.find((row) => row.kind === 'builder')).toMatchObject({
      label: 'Built with',
      value: 'Lovable',
      detail: 'AI app builder, from marks in its code',
      isValueSuspected: false,
    });
    expect(two.find((row) => row.kind === 'builder')).toMatchObject({
      value: 'v0, WordPress',
      detail: 'AI app builder · Site builder',
    });
    expect(readRows([]).some((row) => row.kind === 'builder')).toBe(false);
    expect(readRows(undefined).some((row) => row.kind === 'builder')).toBe(false);
  });

  it('says how the browser reached the page it ended on, when the capture recorded it', () => {
    const page = {
      title: null,
      has_login_form: null,
      destination: { kind: 'brand_site', display_host: 'www[.]polarpay[.]test' } as const,
      form_targets: [],
      code: null,
      brand_match: null,
      screenshot: null,
      captured_at: null,
      urlscan_result_url: null,
    };
    const readDetail = (
      redirects: NonNullable<CandidateRecord['page']>['redirects'],
    ): string | null | undefined =>
      buildEvidenceFacts({
        candidate: buildCandidateRecord({ page: { ...page, redirects } }),
        sharedLinks: NO_SHARED_LINKS,
        screenshotMatch: null,
      }).rows.find((fact) => fact.kind === 'destination')?.detail;

    expect(
      readDetail([
        {
          kind: 'brand_site',
          display_host: 'www[.]polarpay[.]test',
          method: 'http',
          http_status: 301,
        },
      ]),
    ).toBe(
      'The brand’s own site · Instant redirect: the server sent it on before any page loaded (301)',
    );
    expect(readDetail(null)).toBe('The brand’s own site');
    expect(readDetail(undefined)).toBe('The brand’s own site');
  });

  it('counts the sightings with the first and last time and the sources', () => {
    const candidate = buildCandidateRecord();

    const row = buildEvidenceFacts({
      candidate,
      sharedLinks: NO_SHARED_LINKS,
      screenshotMatch: null,
    }).rows.at(-1);

    expect(row).toMatchObject({
      kind: 'sightings',
      value: `3 times, first ${formatDateTime('2026-12-08T12:00:00Z')}`,
      detail: `Certificates · last ${formatDateTime('2026-12-08T18:00:00Z')}`,
    });
  });

  it('lists reported URLs only when a feed reported some', () => {
    const candidate = buildCandidateRecord({ reported_url_count: 2 });

    const row = buildEvidenceFacts({
      candidate,
      sharedLinks: NO_SHARED_LINKS,
      screenshotMatch: null,
    }).rows.at(-1);

    expect(row).toMatchObject({ kind: 'reports', value: '2 URLs in phishing feeds' });
  });

  it('says where the captured page ended: its own site, or another site’s host as a suspected name', () => {
    const page = {
      title: null,
      has_login_form: null,
      destination: null,
      form_targets: [],
      code: null,
      brand_match: null,
      screenshot: null,
      captured_at: null,
      urlscan_result_url: null,
    };
    const readDestination = (destination: PageDestinationFacts | null): EvidenceFactsView =>
      buildEvidenceFacts({
        candidate: buildCandidateRecord({ page: { ...page, destination } }),
        sharedLinks: NO_SHARED_LINKS,
        screenshotMatch: null,
      });

    const ownSite = readDestination({ kind: 'own_site', display_host: 'polarpay-login[.]test' });
    const brandSite = readDestination({ kind: 'brand_site', display_host: 'polarpay[.]test' });

    expect(ownSite.rows.find((fact) => fact.kind === 'destination')).toMatchObject({
      label: 'Final page',
      value: 'This same site',
      isValueSuspected: false,
      detail: null,
    });
    expect(brandSite.rows.find((fact) => fact.kind === 'destination')).toMatchObject({
      value: 'polarpay[.]test',
      isValueSuspected: true,
      detail: 'The brand’s own site',
    });
    expect(brandSite.missingText).not.toContain('page');
    expect(readDestination(null).rows.some((fact) => fact.kind === 'destination')).toBe(false);
  });

  it('puts each shared-evidence link beside its fact', () => {
    const shared: SharedEvidenceLink = {
      text: 'Shared with 4 other candidates',
      queryParams: { shared: 'registrar', with: '0123456789ab' },
    };
    const candidate = buildCandidateRecord({
      registration: { registered_on: '2026-11-10', age_days: 31, registrar: 'Example Registrar' },
    });

    const [row] = buildEvidenceFacts({
      candidate,
      sharedLinks: { ...NO_SHARED_LINKS, registrar: shared },
      screenshotMatch: null,
    }).rows;

    expect(row?.shared).toEqual(shared);
  });
});
