import type {
  BrandClosenessRecord,
  CandidateDetailRecord,
  CandidateRecord,
  DefaultPageClosenessRecord,
  MatchThresholdsRecord,
  ResemblanceMapRecord,
  VisualCheckRecord,
} from '../models/site-data.models';
import type {
  MatchRuleRow,
  ResemblanceMapView,
  VisualCheckView,
  VisualCheckStatus,
  VisualVerdict,
  ScreenshotMatch,
} from '../models/visual-check-view.models';
import type { SimilarityAxis, SimilarityDotRow } from '../models/similarity-dot-plot.models';
import type { ResemblanceStep } from '../models/resemblance-overlay.models';
import { RESEMBLANCE_STEP_STARTS } from '../constants/visual-check-view.constants';
import {
  DEFAULT_PAGE_KIND_IN_WORDS,
  DEFAULT_PAGE_KIND_LABELS,
} from '../constants/contract-labels.constants';

const SIMILARITY_TOLERANCE = 0.00005;
const UNBRANDED_DETAIL =
  'A sandbox capture, checked by hand, that shows none of the brands. A match must beat the closest ordinary page by a margin.';

/** "77.5%": similarities keep one decimal, so close calls stay visible. */
export function formatSimilarity(similarity: number): string {
  return `${(similarity * 100).toFixed(1)}%`;
}

/** "17.4 points": the size of a difference between two similarities. */
export function formatSimilarityPoints(difference: number): string {
  return `${(Math.abs(difference) * 100).toFixed(1)} points`;
}

function formatCutOffPercent(cutOff: number): string {
  const tenths = Math.round(cutOff * 1000);
  return tenths % 10 === 0 ? `${(tenths / 10).toString()}%` : `${(tenths / 10).toFixed(1)}%`;
}

function formatCutOffPoints(margin: number): string {
  return formatCutOffPercent(margin).replace('%', ' points');
}

function isAtLeast(value: number, cutOff: number): boolean {
  return value + SIMILARITY_TOLERANCE >= cutOff;
}

function describeDifference(difference: number): string {
  if (Math.abs(difference) < 0.0005) {
    return 'level';
  }
  return `${formatSimilarityPoints(difference)} ${difference > 0 ? 'above' : 'below'}`;
}

/** The three rules, in the order the matcher applies them. */
export function buildMatchRules(
  closest: BrandClosenessRecord,
  nextBrand: { readonly name: string; readonly similarity: number } | null,
  ordinarySimilarity: number | null,
  thresholds: MatchThresholdsRecord,
): MatchRuleRow[] {
  const similarity = closest.similarity;
  const rules: MatchRuleRow[] = [
    {
      kind: 'min_similarity',
      label: `At least ${formatCutOffPercent(thresholds.min_similarity)} similar`,
      detail: formatSimilarity(similarity),
      state: isAtLeast(similarity, thresholds.min_similarity) ? 'met' : 'missed',
    },
  ];
  const unbrandedLabel = `${formatCutOffPoints(thresholds.min_margin_over_unbranded)} above the closest ordinary page`;
  rules.push(
    ordinarySimilarity === null
      ? {
          kind: 'over_unbranded',
          label: unbrandedLabel,
          detail: 'No ordinary pages to compare with',
          state: 'not_applicable',
        }
      : {
          kind: 'over_unbranded',
          label: unbrandedLabel,
          detail: `Ordinary page ${formatSimilarity(ordinarySimilarity)} · ${describeDifference(similarity - ordinarySimilarity)}`,
          state: isAtLeast(similarity - ordinarySimilarity, thresholds.min_margin_over_unbranded)
            ? 'met'
            : 'missed',
        },
  );
  const nextBrandLabel = `${formatCutOffPoints(thresholds.min_margin_over_next_brand)} above the next brand`;
  rules.push(
    nextBrand === null
      ? {
          kind: 'over_next_brand',
          label: nextBrandLabel,
          detail: 'No other brand to compare with',
          state: 'not_applicable',
        }
      : {
          kind: 'over_next_brand',
          label: nextBrandLabel,
          detail: `${nextBrand.name} ${formatSimilarity(nextBrand.similarity)} · ${describeDifference(similarity - nextBrand.similarity)}`,
          state: isAtLeast(similarity - nextBrand.similarity, thresholds.min_margin_over_next_brand)
            ? 'met'
            : 'missed',
        },
  );
  return rules;
}

function buildAxisRange(values: readonly number[]): { start: number; tickTenths: number[] } {
  const lowest = Math.min(...values);
  const startTenths = Math.max(-10, Math.floor((lowest - 0.02) * 10));
  const stepTenths = 10 - startTenths > 6 ? 2 : 1;
  const alignedStart = Math.floor(startTenths / stepTenths) * stepTenths;
  const tickTenths: number[] = [];
  for (let tenth = alignedStart; tenth <= 10; tenth += stepTenths) {
    tickTenths.push(tenth);
  }
  return { start: alignedStart / 10, tickTenths };
}

function toPosition(value: number, start: number): number {
  const position = ((value - start) / (1 - start)) * 100;
  return Math.min(100, Math.max(0, Math.round(position * 100) / 100));
}

function buildAxis(
  similarities: readonly number[],
  closestSimilarity: number,
  neededSimilarity: number,
): { axis: SimilarityAxis; start: number } {
  const { start, tickTenths } = buildAxisRange([...similarities, Math.min(1, neededSimilarity)]);
  const closestPosition = toPosition(closestSimilarity, start);
  const neededPosition = toPosition(neededSimilarity, start);
  return {
    start,
    axis: {
      ticks: tickTenths.map((tenth) => ({
        value: tenth / 10,
        position: toPosition(tenth / 10, start),
        text: `${(tenth * 10).toString()}%`,
      })),
      neededPosition,
      gapStart: Math.min(closestPosition, neededPosition),
      gapEnd: Math.max(closestPosition, neededPosition),
    },
  };
}

function describeGap(isMatch: boolean, similarity: number, neededSimilarity: number): string {
  if (neededSimilarity > 1) {
    return 'out of reach';
  }
  const difference = similarity - neededSimilarity;
  if (Math.abs(difference) < 0.0005) {
    return 'right at it';
  }
  return isMatch || difference > 0
    ? `${formatSimilarityPoints(difference)} over`
    : `${formatSimilarityPoints(difference)} short`;
}

const RESEMBLANCE_STEPS: readonly ResemblanceStep[] = [0, 1, 2, 3, 4];

/** The tint for a part: how many points of similarity covering it cost. */
export function findResemblanceStep(similarityDrop: number): ResemblanceStep {
  const points = similarityDrop * 100;
  const passedStarts = RESEMBLANCE_STEP_STARTS.filter((stepStart) => points >= stepStart).length;
  return RESEMBLANCE_STEPS[passedStarts] ?? 0;
}

function describeCell(similarityDrop: number): string {
  if (Math.abs(similarityDrop) < 0.0005) {
    return 'Covering this part barely changes the similarity';
  }
  const direction = similarityDrop > 0 ? 'lowers' : 'raises';
  return `Covering this part ${direction} the similarity by ${formatSimilarityPoints(similarityDrop)}`;
}

function formatDropValue(similarityDrop: number): string {
  const text = (Math.abs(similarityDrop) * 100).toFixed(1);
  return similarityDrop < 0 && text !== '0.0' ? `−${text}` : text;
}

function findThird(position: number, count: number): number {
  const middle = (position + 0.5) / count;
  if (middle < 1 / 3) {
    return 0;
  }
  return middle > 2 / 3 ? 2 : 1;
}

const VERTICAL_THIRDS = ['top', 'middle', 'bottom'] as const;
const HORIZONTAL_THIRDS = ['left', 'centre', 'right'] as const;

/** Where a cell sits, in words: "top left", "top", "centre", "right side", "bottom right". */
export function describeArea(index: number, columnCount: number, rowCount: number): string {
  const vertical =
    VERTICAL_THIRDS[findThird(Math.floor(index / columnCount), rowCount)] ?? 'middle';
  const horizontal = HORIZONTAL_THIRDS[findThird(index % columnCount, columnCount)] ?? 'centre';
  if (horizontal === 'centre') {
    return vertical === 'middle' ? 'centre' : vertical;
  }
  return vertical === 'middle' ? `${horizontal} side` : `${vertical} ${horizontal}`;
}

function summarizeMap(drops: readonly number[], columnCount: number, rowCount: number): string {
  let strongestIndex = 0;
  for (let index = 1; index < drops.length; index += 1) {
    if ((drops[index] ?? 0) > (drops[strongestIndex] ?? 0)) {
      strongestIndex = index;
    }
  }
  const strongest = drops[strongestIndex] ?? 0;
  if (findResemblanceStep(strongest) === 0) {
    return 'No one part carries the resemblance: covering any of them changes the similarity by under a point.';
  }
  return `Strongest at the ${describeArea(strongestIndex, columnCount, rowCount)}: covering that part lowers the similarity by ${formatSimilarityPoints(strongest)}.`;
}

export function buildResemblanceMapView(map: ResemblanceMapRecord): ResemblanceMapView {
  const { column_count: columnCount, row_count: rowCount, similarity_drops: drops } = map;
  const columnHeaders = Array.from({ length: columnCount }, (_, column) => (column + 1).toString());
  return {
    columnCount,
    rowCount,
    cells: drops.map((drop, index) => ({
      index,
      step: findResemblanceStep(drop),
      description: describeCell(drop),
    })),
    table: {
      columnHeaders,
      rows: Array.from({ length: rowCount }, (_, row) => ({
        header: (row + 1).toString(),
        cells: drops.slice(row * columnCount, (row + 1) * columnCount).map((drop) => ({
          text: formatDropValue(drop),
          step: findResemblanceStep(drop),
        })),
      })),
    },
    summary: summarizeMap(drops, columnCount, rowCount),
  };
}

function findHigher(first: number | null, second: number | null): number | null {
  if (first === null) {
    return second;
  }
  return second === null ? first : Math.max(first, second);
}

function nameDefaultPage(defaultPage: DefaultPageClosenessRecord): string {
  const label = DEFAULT_PAGE_KIND_LABELS[defaultPage.kind];
  return defaultPage.product_name === null ? label : `${label} (${defaultPage.product_name})`;
}

function describeDefaultPageRow(
  defaultPage: DefaultPageClosenessRecord,
  cutOff: number | null,
): string {
  const base = `${nameDefaultPage(defaultPage)}: a sandbox capture, checked by hand, of a page unrelated sites serve as they are. A match must beat the closest ordinary page by a margin.`;
  return defaultPage.is_match && cutOff !== null
    ? `${base} The screenshot shows this page: it is at least ${formatCutOffPercent(cutOff)} similar, and closer to it than to any brand.`
    : base;
}

function buildDefaultPageRows(
  defaultPage: DefaultPageClosenessRecord | null,
  cutOff: number | null,
  start: number,
): SimilarityDotRow[] {
  return defaultPage === null
    ? []
    : [
        {
          key: 'default_page',
          label: 'Closest default page',
          kind: 'default_page',
          similarityText: formatSimilarity(defaultPage.similarity),
          position: toPosition(defaultPage.similarity, start),
          detail: describeDefaultPageRow(defaultPage, cutOff),
        },
      ];
}

function describeOtherBrands(otherBrandCount: number): string | null {
  if (otherBrandCount === 0) {
    return null;
  }
  return otherBrandCount === 1
    ? '1 more brand, further off'
    : `${otherBrandCount.toString()} more brands, further off`;
}

function findVerdict(check: VisualCheckRecord): VisualVerdict {
  if (check.is_match) {
    return 'brand';
  }
  return check.default_page?.is_match === true &&
    (check.thresholds.min_default_page_similarity ?? null) !== null
    ? 'default_page'
    : 'none';
}

type VerdictText = Pick<
  VisualCheckView,
  'heading' | 'similarityText' | 'similarityLabel' | 'neededSentence'
>;

function describeNeeded(needed: number, isMatch: boolean, similarity: number): string {
  if (needed > 1) {
    return 'No similarity could have cleared all three rules, so a match was out of reach.';
  }
  const gap = describeGap(isMatch, similarity, needed);
  return `A match needs ${formatSimilarity(needed)} here. This page is ${gap}.`;
}

function describeBrandVerdict(
  isMatch: boolean,
  similarity: number,
  closestBrandName: string,
  needed: number,
): VerdictText {
  return {
    heading: isMatch ? `Looks like ${closestBrandName}` : 'No brand match',
    similarityText: formatSimilarity(similarity),
    similarityLabel: isMatch
      ? `similar to ${closestBrandName}’s own page`
      : `similar to ${closestBrandName}’s own page, the closest brand`,
    neededSentence: describeNeeded(needed, isMatch, similarity),
  };
}

function describeDefaultPageVerdict(
  defaultPage: DefaultPageClosenessRecord,
  cutOff: number,
): VerdictText {
  return {
    heading: `Looks like ${DEFAULT_PAGE_KIND_IN_WORDS[defaultPage.kind]}`,
    similarityText: formatSimilarity(defaultPage.similarity),
    similarityLabel:
      defaultPage.product_name === null
        ? 'similar to the closest default page'
        : `similar to ${defaultPage.product_name}’s page, the closest default page`,
    neededSentence:
      `A default page needs ${formatCutOffPercent(cutOff)} and no closer brand. ` +
      `This page is ${describeGap(true, defaultPage.similarity, cutOff)}.`,
  };
}

/**
 * The check as the candidate page shows it; null for a check that lists no brand (never published).
 */
export function buildVisualCheckView(
  check: VisualCheckRecord,
  brandNameById: ReadonlyMap<string, string>,
): VisualCheckView | null {
  const [closest, nextBrand] = check.brands;
  if (closest === undefined) {
    return null;
  }
  const nameOf = (brandId: string): string => brandNameById.get(brandId) ?? brandId;
  const closestBrandName = nameOf(closest.brand_id);
  const needed = check.required_similarity;
  const defaultPage = check.default_page ?? null;
  const defaultPageCutOff = check.thresholds.min_default_page_similarity ?? null;
  const similarities = [
    ...check.brands.map((brand) => brand.similarity),
    ...(check.unbranded_similarity === null ? [] : [check.unbranded_similarity]),
    ...(defaultPage === null ? [] : [defaultPage.similarity]),
  ];
  const { axis, start } = buildAxis(similarities, closest.similarity, needed);
  const brandRows = check.brands.map((brand, index): SimilarityDotRow => ({
    key: brand.brand_id,
    label: nameOf(brand.brand_id),
    kind: index === 0 ? 'closest' : 'brand',
    similarityText: formatSimilarity(brand.similarity),
    position: toPosition(brand.similarity, start),
    detail:
      brand.reference_page === null
        ? `${nameOf(brand.brand_id)}: its closest page has left the reference list`
        : `Closest ${nameOf(brand.brand_id)} page: ${brand.reference_page.shows}`,
  }));
  const unbrandedRows: SimilarityDotRow[] =
    check.unbranded_similarity === null
      ? []
      : [
          {
            key: 'unbranded',
            label: 'Closest unbranded page',
            kind: 'unbranded',
            similarityText: formatSimilarity(check.unbranded_similarity),
            position: toPosition(check.unbranded_similarity, start),
            detail: UNBRANDED_DETAIL,
          },
        ];
  const reference = closest.reference_page;
  const verdict = findVerdict(check);
  const nextBrandSimilarity = nextBrand
    ? { name: nameOf(nextBrand.brand_id), similarity: nextBrand.similarity }
    : null;
  const ordinarySimilarity = findHigher(
    check.unbranded_similarity,
    defaultPage?.similarity ?? null,
  );
  return {
    isMatch: check.is_match,
    verdict,
    closestBrandName,
    neededText: needed > 1 ? 'over 100%' : formatSimilarity(needed),
    gapText: describeGap(check.is_match, closest.similarity, needed),
    ...(verdict === 'default_page' && defaultPage !== null && defaultPageCutOff !== null
      ? describeDefaultPageVerdict(defaultPage, defaultPageCutOff)
      : describeBrandVerdict(check.is_match, closest.similarity, closestBrandName, needed)),
    rows: [
      ...brandRows,
      ...unbrandedRows,
      ...buildDefaultPageRows(defaultPage, defaultPageCutOff, start),
    ],
    otherBrandCount: check.other_brand_count,
    otherBrandsText: describeOtherBrands(check.other_brand_count),
    axis,
    rules: buildMatchRules(closest, nextBrandSimilarity, ordinarySimilarity, check.thresholds),
    referencePage:
      reference === null
        ? null
        : {
            brandName: closestBrandName,
            shows: reference.shows,
            urlscanResultUrl: reference.urlscan_result_url,
          },
    checkedAt: check.checked_at,
    matcherVersion: check.matcher_version,
    resemblanceMap:
      check.resemblance_map === null ? null : buildResemblanceMapView(check.resemblance_map),
  };
}

/** What the brand matcher made of the captured page. */
export function buildVisualCheckStatus(input: {
  candidate: CandidateRecord;
  detail: CandidateDetailRecord | null;
  brandNameById: ReadonlyMap<string, string>;
}): VisualCheckStatus {
  const page = input.candidate.page;
  if (page === null) {
    return { kind: 'no_screenshot' };
  }
  const hasScreenshot = page.screenshot !== null;
  if (input.detail === null) {
    const match = page.brand_match;
    if (!hasScreenshot && match === null) {
      return { kind: 'no_screenshot' };
    }
    return {
      kind: 'brand_match_only',
      brandName:
        match === null ? null : (input.brandNameById.get(match.brand_id) ?? match.brand_id),
      similarityText: match === null ? null : formatSimilarity(match.similarity),
    };
  }
  const check =
    input.detail.visual_check === null
      ? null
      : buildVisualCheckView(input.detail.visual_check, input.brandNameById);
  if (check === null) {
    return hasScreenshot ? { kind: 'not_checked' } : { kind: 'no_screenshot' };
  }
  return { kind: 'checked', check };
}

/** The brand the matcher found our screenshot looks like, or null: no match, or none checked. */
export function findScreenshotMatch(status: VisualCheckStatus): ScreenshotMatch | null {
  switch (status.kind) {
    case 'checked':
      return status.check.isMatch
        ? { brandName: status.check.closestBrandName, similarityText: status.check.similarityText }
        : null;
    case 'brand_match_only':
      return status.brandName === null || status.similarityText === null
        ? null
        : { brandName: status.brandName, similarityText: status.similarityText };
    case 'not_checked':
    case 'no_screenshot':
      return null;
  }
}
