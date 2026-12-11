import type { PageCodeFacts, PageFacts, PageSiteFacts } from '../shared/models/site-data.models';
import {
  buildPageCodeFindingsView,
  buildPageCodeView,
  buildPageSiteRows,
  hasPageCodeFindings,
} from './page-code-view';
import { PAGE_CODE_SIGNS } from '../shared/constants/contract-labels.constants';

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

function buildCode(overrides: Partial<PageCodeFacts> = {}): PageCodeFacts {
  return { signs: [], loaded_from: [], loaded_from_count: 0, ...overrides };
}

const CDN: PageSiteFacts = { kind: 'other_site', display_host: 'cdn[.]example[.]net' };
const BRAND_SITE: PageSiteFacts = { kind: 'brand_site', display_host: 'www[.]polarpay[.]test' };

describe('hasPageCodeFindings', () => {
  it('is false without a page, and for urlscan.io facts alone', () => {
    expect(hasPageCodeFindings(null)).toBe(false);
    expect(
      hasPageCodeFindings(
        buildPage({ urlscan_result_url: 'https://urlscan.io/result/0000/', title: 'Sign in' }),
      ),
    ).toBe(false);
  });

  it('is true when the sandbox read the code, the forms or the redirects, not for a screenshot alone', () => {
    expect(hasPageCodeFindings(buildPage({ screenshot: 'screenshots/0000000000000001.png' }))).toBe(
      false,
    );
    expect(hasPageCodeFindings(buildPage({ code: buildCode() }))).toBe(true);
    expect(hasPageCodeFindings(buildPage({ form_targets: [CDN] }))).toBe(true);
    expect(hasPageCodeFindings(buildPage({ redirects: [] }))).toBe(true);
    expect(
      hasPageCodeFindings(
        buildPage({
          redirects: null,
          site_builders: [{ builder: 'next_starter', kind: 'starter_template', clue: 'title' }],
        }),
      ),
    ).toBe(false);
  });
});

describe('buildPageCodeView', () => {
  it('lists the signs seen first, then every other sign we look for, in the published order', () => {
    const view = buildPageCodeView(buildCode({ signs: ['sends_to_chat_app', 'hides_its_code'] }));
    expect(view.state).toBe('recorded');
    expect(view.signs.map((row) => [row.sign, row.state])).toEqual([
      ['sends_to_chat_app', 'seen'],
      ['hides_its_code', 'seen'],
      ['asks_for_card_number', 'not_seen'],
      ['asks_for_one_time_code', 'not_seen'],
      ['blocks_right_click', 'not_seen'],
      ['checks_for_automation', 'not_seen'],
      ['hides_from_search_engines', 'not_seen'],
    ]);
    expect(view.seenCountText).toBe('2 of 7 seen');
    expect(view.unreadText).toBeNull();
  });

  it('describes only the signs seen, and marks the others with a plain icon', () => {
    const view = buildPageCodeView(buildCode({ signs: ['asks_for_card_number'] }));
    const [seen, notSeen] = view.signs;
    expect(seen?.label).toBe('Asks for a card number');
    expect(seen?.description).toContain('client card number too');
    expect(seen?.icon).toBe('pi pi-credit-card');
    expect(notSeen?.description).toBeNull();
    expect(notSeen?.icon).toBe('pi pi-minus');
  });

  it('says none of the signs was seen, and still lists each one it looked for', () => {
    const view = buildPageCodeView(buildCode());
    expect(view.seenCountText).toBe('None of 7 seen');
    expect(view.signs).toHaveLength(PAGE_CODE_SIGNS.length);
    expect(view.signs.every((row) => row.state === 'not_seen')).toBe(true);
  });

  it('lists no signs when the capture ran out of time before the HTML, but keeps the sites', () => {
    const view = buildPageCodeView(
      buildCode({ signs: null, loaded_from: [CDN], loaded_from_count: 1 }),
    );
    expect(view.state).toBe('html_not_read');
    expect(view.signs).toEqual([]);
    expect(view.seenCountText).toBeNull();
    expect(view.unreadText).toBe('Not read: the capture ran out of time before the page’s HTML.');
    expect(view.loadedFrom.map((site) => site.displayHost)).toEqual(['cdn[.]example[.]net']);
    expect(view.isLoadedFromShown).toBe(true);
  });

  it('says where files came from only when it noted a site or read the code', () => {
    expect(buildPageCodeView(buildCode()).isLoadedFromShown).toBe(true);
    expect(buildPageCodeView(buildCode({ signs: null })).isLoadedFromShown).toBe(false);
    expect(buildPageCodeView(null).isLoadedFromShown).toBe(false);
  });

  it('says the code was not recorded for a capture from before our sandbox read it', () => {
    const view = buildPageCodeView(null);
    expect(view.state).toBe('not_recorded');
    expect(view.signs).toEqual([]);
    expect(view.unreadText).toContain('Not recorded');
    expect(view.loadedFrom).toEqual([]);
    expect(view.moreLoadedFromText).toBeNull();
  });

  it('counts the sites the published list leaves out', () => {
    const loadedFrom = Array.from({ length: 8 }, (_, index): PageSiteFacts => ({
      kind: 'other_site',
      display_host: `cdn${index.toString()}[.]example[.]net`,
    }));
    const view = buildPageCodeView(buildCode({ loaded_from: loadedFrom, loaded_from_count: 11 }));
    expect(view.loadedFrom).toHaveLength(8);
    expect(view.moreLoadedFromText).toBe('and 3 more');
  });
});

describe('buildPageSiteRows', () => {
  it('keeps the published order and names whose site each host is', () => {
    expect(buildPageSiteRows([BRAND_SITE, CDN])).toEqual([
      {
        kind: 'brand_site',
        displayHost: 'www[.]polarpay[.]test',
        kindLabel: 'The brand’s own site',
      },
      { kind: 'other_site', displayHost: 'cdn[.]example[.]net', kindLabel: 'Another site' },
    ]);
  });
});

describe('buildPageCodeFindingsView', () => {
  it('puts the form targets beside what the code does', () => {
    const view = buildPageCodeFindingsView(
      buildPage({
        form_targets: [{ kind: 'own_site', display_host: 'polarpay-login[.]example' }],
        code: buildCode({
          signs: ['blocks_right_click'],
          loaded_from: [BRAND_SITE],
          loaded_from_count: 1,
        }),
      }),
    );
    expect(view.formTargets.map((target) => target.kindLabel)).toEqual(['This same site']);
    expect(view.code.seenCountText).toBe('1 of 7 seen');
    expect(view.code.loadedFrom.map((site) => site.kind)).toEqual(['brand_site']);
    expect(view.builders).toEqual([]);
    expect(view.redirects).toEqual([]);
    expect(view.redirectSummary).toBeNull();
  });

  it('lists the redirect chain and the builders when the capture recorded them', () => {
    const view = buildPageCodeFindingsView(
      buildPage({
        redirects: [
          {
            kind: 'own_site',
            display_host: 'www[.]polarpay-login[.]test',
            method: 'http',
            http_status: 301,
          },
          {
            kind: 'other_site',
            display_host: 'cdn[.]example[.]net',
            method: 'page',
            http_status: null,
          },
        ],
        site_builders: [{ builder: 'vite_starter', kind: 'starter_template', clue: 'title' }],
      }),
    );
    expect(view.redirectSummary).toBe('2 redirects: server 301, page');
    expect(view.redirects.map((step) => [step.position, step.howText])).toEqual([
      [1, 'Server redirect (301)'],
      [2, 'The page sent it on'],
    ]);
    expect(view.builders.map((row) => [row.name, row.kindLabel, row.clueText])).toEqual([
      ['Vite starter', 'Starter template, unchanged', 'from the builder’s default title'],
    ]);
  });

  it('says a page was served where it was asked for, with no chain to list', () => {
    const view = buildPageCodeFindingsView(buildPage({ redirects: [] }));
    expect(view.redirectSummary).toBe('No redirect');
    expect(view.redirects).toEqual([]);
  });
});
