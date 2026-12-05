import { toSafeLink } from './safe-link';
import { PROJECT_REPOSITORY_URL } from '../../constants/safe-link.constants';

const URLSCAN_RESULT = 'https://urlscan.io/result/00000000-0000-4000-8000-000000000001/';
const REGULATOR_PAGE = 'https://www.osc.ca/en/investors/warnings/polar-pay-invest';

describe('toSafeLink', () => {
  it('links a urlscan.io result page', () => {
    expect(toSafeLink('urlscan-result', URLSCAN_RESULT)).toBe(URLSCAN_RESULT);
  });

  it('refuses any other address as a urlscan result', () => {
    for (const url of [
      'https://urlscan.io/search/#page.domain:polarpay.test',
      'https://urlscan.io/result/00000000-0000-4000-8000-000000000001/../../redirect',
      'https://urlscan.io.example/result/00000000-0000-4000-8000-000000000001/',
      'http://urlscan.io/result/00000000-0000-4000-8000-000000000001/',
      REGULATOR_PAGE,
    ]) {
      expect(toSafeLink('urlscan-result', url)).toBeNull();
    }
  });

  it("links a page on a regulator's own site or its subdomains", () => {
    expect(toSafeLink('regulator-page', REGULATOR_PAGE)).toBe(REGULATOR_PAGE);
    expect(toSafeLink('regulator-page', 'https://osc.ca/')).toBe('https://osc.ca/');
  });

  it('refuses look-alike hosts, ports and credentials as a regulator page', () => {
    for (const url of [
      'https://www.osc.ca.polarpay.test/en/investors/warnings',
      'https://evilosc.ca/en/investors/warnings',
      'https://www.osc.ca:8443/en/investors/warnings',
      'https://reader@www.osc.ca/en/investors/warnings',
      'https://polarpay-invest.test/',
      URLSCAN_RESULT,
    ]) {
      expect(toSafeLink('regulator-page', url)).toBeNull();
    }
  });

  it('links any plain https source page', () => {
    expect(toSafeLink('source-page', 'https://phishunt.io/')).toBe('https://phishunt.io/');
  });

  it("links only the project's own repository as its source code", () => {
    expect(toSafeLink('project-repository', PROJECT_REPOSITORY_URL)).toBe(PROJECT_REPOSITORY_URL);
    for (const url of [
      'https://github.com/',
      `${PROJECT_REPOSITORY_URL}/issues`,
      'https://github.com/KelvinWCH/canada-phishing-radar.example.org',
      'https://phishunt.io/',
    ]) {
      expect(toSafeLink('project-repository', url)).toBeNull();
    }
  });

  it('never links a missing, non-https or attribute-breaking address', () => {
    for (const kind of [
      'urlscan-result',
      'regulator-page',
      'source-page',
      'project-repository',
    ] as const) {
      for (const url of [
        null,
        'javascript:alert(1)',
        'http://www.osc.ca/',
        'https://www.osc.ca/"onmouseover=x',
        'https://www.osc.ca/ space',
        'HTTPS://phishunt.io/',
      ]) {
        expect(toSafeLink(kind, url)).toBeNull();
      }
    }
  });
});
