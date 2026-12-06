import type { PageFacts } from '../models/site-data.models';
import { buildCandidateRecord } from '../testing/candidate-records';
import { buildEvidenceSentence } from './evidence-sentence-view';

const REFERENCE = '2026-12-09T05:00:00Z';

function buildPage(overrides: Partial<PageFacts> = {}): PageFacts {
  return {
    title: 'Sign in',
    has_login_form: true,
    destination: null,
    form_targets: [],
    code: null,
    brand_match: null,
    screenshot: null,
    captured_at: null,
    urlscan_result_url: null,
    ...overrides,
  };
}

describe('buildEvidenceSentence', () => {
  it('joins registration, certificate and page into one sentence', () => {
    const candidate = buildCandidateRecord({
      registration: { registered_on: '2026-11-30', registrar: 'Example Registrar', age_days: 9 },
      certificate: { issuer: 'Example CA', not_before: '2026-12-07T03:00:00Z', san_count: 2 },
      page: buildPage(),
    });
    expect(buildEvidenceSentence({ candidate, visualBrandName: null, reference: REFERENCE })).toBe(
      'Registered 9 days ago, certificate issued 2 days ago, captured page has a sign-in form',
    );
  });

  it('says what the screenshot looks like, never that the page is the brand’s', () => {
    const candidate = buildCandidateRecord({
      page: buildPage({ brand_match: { brand_id: 'polarpay', similarity: 0.82 } }),
    });
    expect(
      buildEvidenceSentence({ candidate, visualBrandName: 'PolarPay', reference: REFERENCE }),
    ).toBe('Captured page has a sign-in form and looks like PolarPay');
  });

  it('says so when the page has no sign-in form', () => {
    const candidate = buildCandidateRecord({ page: buildPage({ has_login_form: false }) });
    expect(buildEvidenceSentence({ candidate, visualBrandName: null, reference: REFERENCE })).toBe(
      'Captured page has no sign-in form',
    );
  });

  it('says where a page that left its own site led on to, instead of what it showed there', () => {
    const toBrand = buildCandidateRecord({
      registration: { registered_on: '2015-11-30', registrar: 'Example Registrar', age_days: 4027 },
      page: buildPage({
        has_login_form: false,
        destination: { kind: 'brand_site', display_host: 'www[.]polarpay[.]test' },
      }),
    });
    expect(
      buildEvidenceSentence({ candidate: toBrand, visualBrandName: null, reference: REFERENCE }),
    ).toBe('Registered 11 years ago, captured page led on to the brand’s own site');

    const elsewhere = buildCandidateRecord({
      page: buildPage({
        brand_match: { brand_id: 'polarpay', similarity: 0.82 },
        destination: { kind: 'other_site', display_host: 'parked[.]example[.]com' },
      }),
    });
    expect(
      buildEvidenceSentence({
        candidate: elsewhere,
        visualBrandName: 'PolarPay',
        reference: REFERENCE,
      }),
    ).toBe('Captured page led on to another site');
  });

  it('says when the server sent the browser straight on to the brand’s own site', () => {
    const candidate = buildCandidateRecord({
      page: buildPage({
        destination: { kind: 'brand_site', display_host: 'www[.]polarpay[.]test' },
        redirects: [
          {
            kind: 'brand_site',
            display_host: 'www[.]polarpay[.]test',
            method: 'http',
            http_status: 301,
          },
        ],
      }),
    });
    expect(buildEvidenceSentence({ candidate, visualBrandName: null, reference: REFERENCE })).toBe(
      'The server sent it straight on to the brand’s own site',
    );
  });

  it('names a default page, on its own site or on the site it led on to', () => {
    const parkedHere = buildCandidateRecord({
      page: buildPage({
        has_login_form: false,
        default_page: { kind: 'parked', product_name: null },
        destination: { kind: 'own_site', display_host: 'polarpay-login[.]test' },
      }),
    });
    const parkedThere = buildCandidateRecord({
      page: buildPage({
        default_page: { kind: 'parked', product_name: 'Sedo' },
        destination: { kind: 'other_site', display_host: 'sedo[.]com' },
      }),
    });
    expect(
      buildEvidenceSentence({ candidate: parkedHere, visualBrandName: null, reference: REFERENCE }),
    ).toBe('Captured page is a parking or for-sale page');
    expect(
      buildEvidenceSentence({
        candidate: parkedThere,
        visualBrandName: null,
        reference: REFERENCE,
      }),
    ).toBe('Captured page led on to a parking or for-sale page');
  });

  it('says the page looks like a default page the brand matcher told from its screenshot', () => {
    const candidate = buildCandidateRecord({
      page: buildPage({
        default_page: { kind: 'parked', product_name: 'ParkLogic', from_screenshot: true },
        destination: { kind: 'own_site', display_host: 'polarpay-login[.]test' },
      }),
    });
    expect(buildEvidenceSentence({ candidate, visualBrandName: null, reference: REFERENCE })).toBe(
      'Captured page looks like a parking or for-sale page',
    );
  });

  it('says what a page that stayed on its own site was made with', () => {
    const candidate = buildCandidateRecord({
      page: buildPage({
        site_builders: [{ builder: 'lovable', kind: 'app_builder', clue: 'page_code' }],
      }),
    });
    expect(buildEvidenceSentence({ candidate, visualBrandName: null, reference: REFERENCE })).toBe(
      'Captured page has a sign-in form and was made with Lovable',
    );
  });

  it('describes a page that stayed on its own site by what it showed', () => {
    const candidate = buildCandidateRecord({
      page: buildPage({ destination: { kind: 'own_site', display_host: 'polarpay-login[.]test' } }),
    });
    expect(buildEvidenceSentence({ candidate, visualBrandName: null, reference: REFERENCE })).toBe(
      'Captured page has a sign-in form',
    );
  });

  it('leaves out the facts we do not have', () => {
    const candidate = buildCandidateRecord({
      registration: { registered_on: null, registrar: 'Example Registrar', age_days: null },
      certificate: { issuer: 'Example CA', not_before: '2026-12-09T02:00:00Z', san_count: null },
      page: buildPage({ has_login_form: null }),
    });
    expect(buildEvidenceSentence({ candidate, visualBrandName: null, reference: REFERENCE })).toBe(
      'Certificate issued 3 hours ago',
    );
  });

  it('falls back on the registration age when the day is missing', () => {
    const candidate = buildCandidateRecord({
      registration: { registered_on: null, registrar: null, age_days: 1 },
    });
    expect(buildEvidenceSentence({ candidate, visualBrandName: null, reference: REFERENCE })).toBe(
      'Registered 1 day ago',
    );
  });

  it('is null when nothing is known', () => {
    expect(
      buildEvidenceSentence({
        candidate: buildCandidateRecord(),
        visualBrandName: null,
        reference: REFERENCE,
      }),
    ).toBeNull();
  });
});
