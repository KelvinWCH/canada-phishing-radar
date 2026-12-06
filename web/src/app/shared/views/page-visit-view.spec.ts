import { describe, expect, it } from 'vitest';
import type { RedirectStepFacts } from '../models/site-data.models';
import {
  buildRedirectRows,
  buildSiteBuilderRows,
  describeDefaultPage,
  describeRedirects,
  describeSiteBuilderNames,
  isInstantRedirectToBrand,
} from './page-visit-view';

const TO_WWW: RedirectStepFacts = {
  kind: 'own_site',
  display_host: 'www[.]polarpay-login[.]test',
  method: 'http',
  http_status: 301,
};
const SERVER_TO_BRAND: RedirectStepFacts = {
  kind: 'brand_site',
  display_host: 'www[.]polarpay[.]test',
  method: 'http',
  http_status: 302,
};
const PAGE_TO_BRAND: RedirectStepFacts = {
  kind: 'brand_site',
  display_host: 'www[.]polarpay[.]test',
  method: 'page',
  http_status: null,
};
const PAGE_TO_OTHER: RedirectStepFacts = {
  kind: 'other_site',
  display_host: 'cdn[.]example[.]net',
  method: 'page',
  http_status: null,
};

describe('isInstantRedirectToBrand', () => {
  it('is true when only server redirects led to the brand’s own site', () => {
    expect(isInstantRedirectToBrand([SERVER_TO_BRAND])).toBe(true);
    expect(isInstantRedirectToBrand([TO_WWW, SERVER_TO_BRAND])).toBe(true);
  });

  it('is false once a page sent the browser on first, or the brand’s site was never reached', () => {
    expect(isInstantRedirectToBrand([PAGE_TO_BRAND])).toBe(false);
    expect(isInstantRedirectToBrand([PAGE_TO_OTHER, SERVER_TO_BRAND])).toBe(false);
    expect(isInstantRedirectToBrand([TO_WWW])).toBe(false);
    expect(isInstantRedirectToBrand([])).toBe(false);
    expect(isInstantRedirectToBrand(null)).toBe(false);
    expect(isInstantRedirectToBrand(undefined)).toBe(false);
  });
});

describe('describeRedirects', () => {
  it('says nothing when the capture didn’t record its redirects', () => {
    expect(describeRedirects(null)).toBeNull();
    expect(describeRedirects(undefined)).toBeNull();
  });

  it('says when the page was served where it was asked for', () => {
    expect(describeRedirects([])).toBe('No redirect');
  });

  it('names the instant redirect to the brand with the server’s status', () => {
    expect(describeRedirects([SERVER_TO_BRAND])).toBe(
      'Instant redirect: the server sent it on before any page loaded (302)',
    );
    expect(describeRedirects([TO_WWW, SERVER_TO_BRAND])).toBe(
      'Instant redirect: the server sent it on before any page loaded (301)',
    );
  });

  it('describes one step by who made it, and a chain step by step', () => {
    expect(describeRedirects([TO_WWW])).toBe('Server redirect (301)');
    expect(describeRedirects([PAGE_TO_OTHER])).toBe('The page sent it on');
    expect(describeRedirects([TO_WWW, PAGE_TO_OTHER, PAGE_TO_BRAND])).toBe(
      '3 redirects: server 301, page, page',
    );
  });
});

describe('describeDefaultPage', () => {
  it('names whose default page it is when we know', () => {
    expect(describeDefaultPage({ kind: 'server_default', product_name: 'nginx' })).toBe(
      'Server default page (nginx)',
    );
    expect(describeDefaultPage({ kind: 'parked', product_name: null })).toBe('Parked or for sale');
  });

  it('says when the brand matcher told it from the screenshot', () => {
    expect(
      describeDefaultPage({ kind: 'parked', product_name: 'ParkLogic', from_screenshot: true }),
    ).toBe('Parked or for sale (ParkLogic), by its screenshot');
    expect(describeDefaultPage({ kind: 'error', product_name: null, from_screenshot: false })).toBe(
      'Error page',
    );
  });
});

describe('buildRedirectRows', () => {
  it('numbers the steps in order and says whose site each led to and how', () => {
    expect(buildRedirectRows([TO_WWW, PAGE_TO_BRAND])).toEqual([
      {
        position: 1,
        displayHost: 'www[.]polarpay-login[.]test',
        kind: 'own_site',
        kindLabel: 'This same site',
        howText: 'Server redirect (301)',
      },
      {
        position: 2,
        displayHost: 'www[.]polarpay[.]test',
        kind: 'brand_site',
        kindLabel: 'The brand’s own site',
        howText: 'The page sent it on',
      },
    ]);
  });
});

describe('site builders', () => {
  it('names each builder with what sort of maker it is and what showed it', () => {
    expect(
      buildSiteBuilderRows([{ builder: 'lovable', kind: 'app_builder', clue: 'page_code' }]),
    ).toEqual([
      {
        builder: 'lovable',
        kind: 'app_builder',
        name: 'Lovable',
        kindLabel: 'AI app builder',
        clueText: 'from marks in its code',
      },
    ]);
  });

  it('joins the builders’ names, and says nothing without one', () => {
    expect(
      describeSiteBuilderNames([
        { builder: 'wordpress', kind: 'site_builder', clue: 'loaded_files' },
        { builder: 'tilda', kind: 'site_builder', clue: 'address' },
      ]),
    ).toBe('WordPress, Tilda');
    expect(describeSiteBuilderNames([])).toBeNull();
    expect(describeSiteBuilderNames(undefined)).toBeNull();
  });
});
