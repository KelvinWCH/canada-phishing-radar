import type { VisualCheckRecord } from '../models/site-data.models';
import { buildResemblanceMap, buildVisualCheck } from '../testing/candidate-records';
import {
  buildResemblanceMapView,
  buildVisualCheckView,
  describeArea,
  findResemblanceStep,
  formatSimilarity,
} from './visual-check-view';
import type { VisualCheckView } from '../models/visual-check-view.models';
import { VISUAL_CHECK_NOTE } from '../constants/visual-check-view.constants';

const BRAND_NAME_BY_ID = new Map([
  ['polarpay', 'PolarPay'],
  ['northwind', 'Northwind Credit Union'],
  ['lumen-bank', 'Lumen Bank'],
]);

function buildView(overrides: Partial<VisualCheckRecord> = {}): VisualCheckView {
  const view = buildVisualCheckView(buildVisualCheck(overrides), BRAND_NAME_BY_ID);
  if (view === null) {
    throw new Error('expected a view');
  }
  return view;
}

const NEAR_MISS: Partial<VisualCheckRecord> = {
  is_match: false,
  brands: [
    { brand_id: 'northwind', similarity: 0.708, reference_page: null },
    { brand_id: 'polarpay', similarity: 0.6164, reference_page: null },
  ],
  unbranded_similarity: 0.6183,
  required_similarity: 0.7683,
};

const PARKING_PAGE = {
  kind: 'parked',
  product_name: 'ParkLogic',
  similarity: 0.6,
  is_match: false,
} as const;

const WITH_DEFAULT_PAGE: Partial<VisualCheckRecord> = {
  thresholds: {
    min_similarity: 0.75,
    min_margin_over_unbranded: 0.15,
    min_margin_over_next_brand: 0.08,
    min_default_page_similarity: 0.86,
  },
};

describe('buildVisualCheckView', () => {
  it('names the brand a match looks like, with its similarity and the one it needed', () => {
    const view = buildView();
    expect(view.isMatch).toBe(true);
    expect(view.heading).toBe('Looks like PolarPay');
    expect([view.similarityText, view.neededText, view.gapText]).toEqual([
      '78.1%',
      '76.2%',
      '1.9 points over',
    ]);
    expect(view.neededSentence).toBe('A match needs 76.2% here. This page is 1.9 points over.');
    expect(view.similarityLabel).toBe('similar to PolarPay’s own page');
    expect([view.checkedAt, view.matcherVersion]).toEqual([
      '2026-12-08T13:00:00Z',
      'clip-b32-test',
    ]);
  });

  it('says how far a near miss fell short of a match, never naming a brand it looks like', () => {
    const view = buildView(NEAR_MISS);
    expect(view.heading).toBe('No brand match');
    expect(view.closestBrandName).toBe('Northwind Credit Union');
    expect(view.similarityLabel).toBe(
      'similar to Northwind Credit Union’s own page, the closest brand',
    );
    expect([view.similarityText, view.neededText, view.gapText]).toEqual([
      '70.8%',
      '76.8%',
      '6.0 points short',
    ]);
  });

  it('calls a match out of reach when an ordinary page or brand is too close for any screenshot', () => {
    const view = buildView({ ...NEAR_MISS, unbranded_similarity: 0.91, required_similarity: 1.06 });
    expect([view.neededText, view.gapText]).toEqual(['over 100%', 'out of reach']);
    expect(view.neededSentence).toBe(
      'No similarity could have cleared all three rules, so a match was out of reach.',
    );
    expect(view.axis.neededPosition).toBe(100);
  });

  it('lists the brands closest first, then the closest unbranded page', () => {
    const view = buildView({ other_brand_count: 4 });
    expect(view.rows.map((row) => [row.label, row.kind, row.similarityText])).toEqual([
      ['PolarPay', 'closest', '78.1%'],
      ['Northwind Credit Union', 'brand', '65.2%'],
      ['Lumen Bank', 'brand', '60.0%'],
      ['Closest unbranded page', 'unbranded', '61.2%'],
    ]);
    expect(view.rows.map((row) => row.detail)).toEqual([
      'Closest PolarPay page: Sign-in page',
      'Closest Northwind Credit Union page: Home page',
      'Lumen Bank: its closest page has left the reference list',
      'A sandbox capture, checked by hand, that shows none of the brands. A match must beat the closest ordinary page by a margin.',
    ]);
    expect(view.otherBrandCount).toBe(4);
    expect(view.otherBrandsText).toBe('4 more brands, further off');
    expect(buildView({ other_brand_count: 1 }).otherBrandsText).toBe('1 more brand, further off');
    expect(buildView().otherBrandsText).toBeNull();
  });

  it('lists the closest default page last, naming what it is', () => {
    const view = buildView({
      ...WITH_DEFAULT_PAGE,
      default_page: { ...PARKING_PAGE, similarity: 0.55 },
    });
    expect(view.rows.at(-1)).toMatchObject({
      key: 'default_page',
      label: 'Closest default page',
      kind: 'default_page',
      similarityText: '55.0%',
      detail:
        'Parked or for sale (ParkLogic): a sandbox capture, checked by hand, of a page unrelated sites serve as they are. A match must beat the closest ordinary page by a margin.',
    });
    expect(view.verdict).toBe('brand');
    expect(view.axis.ticks[0]?.text).toBe('50%');
  });

  it('measures the margin over the closer of the unbranded page and the default page', () => {
    const view = buildView({
      ...WITH_DEFAULT_PAGE,
      is_match: false,
      default_page: { ...PARKING_PAGE, similarity: 0.66 },
      required_similarity: 0.81,
    });
    expect(view.rules[1]).toEqual({
      kind: 'over_unbranded',
      label: '15 points above the closest ordinary page',
      detail: 'Ordinary page 66.0% · 12.1 points above',
      state: 'missed',
    });
    expect(view.verdict).toBe('none');
    expect(view.heading).toBe('No brand match');
  });

  it('says the screenshot looks like a default page it is closer to than any brand', () => {
    const view = buildView({
      ...WITH_DEFAULT_PAGE,
      is_match: false,
      brands: [{ brand_id: 'northwind', similarity: 0.58, reference_page: null }],
      default_page: { ...PARKING_PAGE, similarity: 0.9512, is_match: true },
      required_similarity: 1.1012,
    });
    expect(view.isMatch).toBe(false);
    expect(view.verdict).toBe('default_page');
    expect(view.heading).toBe('Looks like a parking or for-sale page');
    expect([view.similarityText, view.similarityLabel]).toEqual([
      '95.1%',
      'similar to ParkLogic’s page, the closest default page',
    ]);
    expect(view.neededSentence).toBe(
      'A default page needs 86% and no closer brand. This page is 9.1 points over.',
    );
    expect(view.rows.at(-1)?.detail).toContain(
      'The screenshot shows this page: it is at least 86% similar, and closer to it than to any brand.',
    );
    expect(view.neededText).toBe('over 100%');
  });

  it('names a default page by its kind alone when we do not know whose it is', () => {
    const view = buildView({
      ...WITH_DEFAULT_PAGE,
      is_match: false,
      default_page: { kind: 'browser_check', product_name: null, similarity: 0.97, is_match: true },
      required_similarity: 1.12,
    });
    expect(view.heading).toBe('Looks like a bot check or block page');
    expect(view.similarityLabel).toBe('similar to the closest default page');
  });

  it('keeps a check from before default pages as it was', () => {
    const view = buildView({ default_page: { ...PARKING_PAGE, similarity: 0.97, is_match: true } });
    expect(view.verdict).toBe('brand');
    expect(buildView(NEAR_MISS).rows.map((row) => row.kind)).not.toContain('default_page');
    expect(buildView({ ...NEAR_MISS, default_page: null }).verdict).toBe('none');
  });

  it('starts the axis at a round tenth below the lowest similarity and ends it at 100%', () => {
    const view = buildView();
    expect(view.axis.ticks.map((tick) => [tick.text, tick.position])).toEqual([
      ['50%', 0],
      ['60%', 20],
      ['70%', 40],
      ['80%', 60],
      ['90%', 80],
      ['100%', 100],
    ]);
    const positionByLabel = new Map(view.rows.map((row) => [row.label, row.position]));
    expect(positionByLabel.get('PolarPay')).toBe(56.2);
    expect(positionByLabel.get('Lumen Bank')).toBe(20);
    expect(view.axis.neededPosition).toBe(52.4);
    expect([view.axis.gapStart, view.axis.gapEnd]).toEqual([52.4, 56.2]);
  });

  it('ticks every 20 points when the similarities spread wide', () => {
    const view = buildView({
      brands: [
        { brand_id: 'polarpay', similarity: 0.42, reference_page: null },
        { brand_id: 'northwind', similarity: 0.18, reference_page: null },
      ],
      is_match: false,
      unbranded_similarity: null,
      required_similarity: 0.75,
    });
    expect(view.axis.ticks.map((tick) => tick.text)).toEqual([
      '0%',
      '20%',
      '40%',
      '60%',
      '80%',
      '100%',
    ]);
  });

  it('checks the three rules, with the numbers behind each', () => {
    expect(buildView().rules.map((rule) => [rule.label, rule.detail, rule.state])).toEqual([
      ['At least 75% similar', '78.1%', 'met'],
      [
        '15 points above the closest ordinary page',
        'Ordinary page 61.2% · 16.9 points above',
        'met',
      ],
      ['8 points above the next brand', 'Northwind Credit Union 65.2% · 12.9 points above', 'met'],
    ]);
    expect(buildView(NEAR_MISS).rules.map((rule) => [rule.kind, rule.state])).toEqual([
      ['min_similarity', 'missed'],
      ['over_unbranded', 'missed'],
      ['over_next_brand', 'met'],
    ]);
  });

  it('passes a rule met to the published four decimals', () => {
    const view = buildView({
      brands: [{ brand_id: 'polarpay', similarity: 0.7507, reference_page: null }],
      unbranded_similarity: 0.6007,
      required_similarity: 0.7507,
    });
    expect(view.rules.map((rule) => rule.state)).toEqual(['met', 'met', 'not_applicable']);
    expect(view.gapText).toBe('right at it');
  });

  it('leaves out the rules with nothing to compare against', () => {
    const view = buildView({
      brands: [{ brand_id: 'polarpay', similarity: 0.8, reference_page: null }],
      unbranded_similarity: null,
      required_similarity: 0.75,
    });
    expect(view.rules.map((rule) => [rule.detail, rule.state])).toEqual([
      ['80.0%', 'met'],
      ['No ordinary pages to compare with', 'not_applicable'],
      ['No other brand to compare with', 'not_applicable'],
    ]);
    expect(view.rows.map((row) => row.kind)).toEqual(['closest']);
  });

  it('gives the closest brand’s reference page, or none once it left the list', () => {
    expect(buildView().referencePage).toEqual({
      brandName: 'PolarPay',
      shows: 'Sign-in page',
      urlscanResultUrl: 'https://urlscan.io/result/00000000-0000-4000-8000-000000000101/',
    });
    expect(buildView(NEAR_MISS).referencePage).toBeNull();
  });

  it('shows a brand id when brands.json does not name it', () => {
    const view = buildVisualCheckView(buildVisualCheck(), new Map());
    expect(view?.heading).toBe('Looks like polarpay');
  });

  it('has no map for a check that was not mapped', () => {
    expect(buildView({ resemblance_map: null }).resemblanceMap).toBeNull();
    expect(buildView().resemblanceMap?.cells).toHaveLength(40);
  });

  it('words the matcher as a look at the picture, never a verdict on the site', () => {
    expect(VISUAL_CHECK_NOTE).toContain('not proof');
    expect(VISUAL_CHECK_NOTE).not.toMatch(/confirmed|malicious|phishing site/i);
  });
});

describe('findResemblanceStep', () => {
  it('tints a part from 1 point of lost similarity, darker every 2 points up to 7', () => {
    expect(
      [-0.05, 0, 0.0099, 0.01, 0.0299, 0.03, 0.05, 0.0699, 0.07, 0.2].map(findResemblanceStep),
    ).toEqual([0, 0, 0, 1, 1, 2, 3, 3, 4, 4]);
  });
});

describe('buildResemblanceMapView', () => {
  it('describes each part, and lists the drops in points row by row', () => {
    const view = buildResemblanceMapView(buildResemblanceMap());
    expect(view.cells.slice(0, 2).map((cell) => [cell.step, cell.description])).toEqual([
      [4, 'Covering this part lowers the similarity by 8.2 points'],
      [2, 'Covering this part lowers the similarity by 4.5 points'],
    ]);
    expect(view.cells[39]?.description).toBe(
      'Covering this part raises the similarity by 1.3 points',
    );
    expect(view.table.columnHeaders).toEqual(['1', '2', '3', '4', '5', '6', '7', '8']);
    expect(view.table.rows.map((row) => row.header)).toEqual(['1', '2', '3', '4', '5']);
    expect(view.table.rows[0]?.cells.slice(0, 3)).toEqual([
      { text: '8.2', step: 4 },
      { text: '4.5', step: 2 },
      { text: '0.2', step: 0 },
    ]);
    expect(view.table.rows[4]?.cells.at(-1)).toEqual({ text: '−1.3', step: 0 });
  });

  it('sums the map up by where it is strongest', () => {
    expect(buildResemblanceMapView(buildResemblanceMap()).summary).toBe(
      'Strongest at the top left: covering that part lowers the similarity by 8.2 points.',
    );
  });

  it('says so when no part carries the resemblance', () => {
    const weak = buildResemblanceMap({
      similarity_drops: Array.from({ length: 40 }, (_, index) =>
        index % 2 === 0 ? 0.008 : -0.006,
      ),
    });
    expect(buildResemblanceMapView(weak).summary).toBe(
      'No one part carries the resemblance: covering any of them changes the similarity by under a point.',
    );
    expect(buildResemblanceMapView(weak).cells.every((cell) => cell.step === 0)).toBe(true);
  });

  it('never prints a minus sign before a drop that rounds to zero', () => {
    const map = buildResemblanceMap({
      similarity_drops: Array.from({ length: 40 }, () => -0.0004),
    });
    expect(buildResemblanceMapView(map).table.rows[0]?.cells[0]?.text).toBe('0.0');
    expect(buildResemblanceMapView(map).cells[0]?.description).toBe(
      'Covering this part barely changes the similarity',
    );
  });
});

describe('describeArea', () => {
  it('names the third of the page a part sits in', () => {
    expect([0, 3, 7, 16, 20, 23, 32, 36, 39].map((index) => describeArea(index, 8, 5))).toEqual([
      'top left',
      'top',
      'top right',
      'left side',
      'centre',
      'right side',
      'bottom left',
      'bottom',
      'bottom right',
    ]);
  });
});

describe('formatSimilarity', () => {
  it('keeps one decimal', () => {
    expect([0.75, 0.7507, 1].map(formatSimilarity)).toEqual(['75.0%', '75.1%', '100.0%']);
  });
});
