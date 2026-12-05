import type { SimilarityAxis, SimilarityDotRow } from './similarity-dot-plot.models';
import type { ResemblanceCell, ResemblanceStep } from './resemblance-overlay.models';

/** One of the three rules a match must pass, and how the screenshot did. */
export interface MatchRuleRow {
  readonly kind: MatchRuleKind;
  readonly label: string;
  readonly detail: string;
  readonly state: MatchRuleState;
}

/** One part in the map's table: its drop in points ("8.6", "−0.6") and its tint. */
export interface ResemblanceTableCell {
  readonly text: string;
  readonly step: ResemblanceStep;
}

/** The map as a table: a row per grid row from the top, a value per part from the left. */
export interface ResemblanceTable {
  readonly columnHeaders: readonly string[];
  readonly rows: readonly {
    readonly header: string;
    readonly cells: readonly ResemblanceTableCell[];
  }[];
}

export interface ResemblanceMapView {
  readonly columnCount: number;
  readonly rowCount: number;
  readonly cells: readonly ResemblanceCell[];
  readonly table: ResemblanceTable;
  readonly summary: string;
}

/**
 * The brand's own page the screenshot was compared with, and its urlscan.io scan (never its image).
 */
export interface ReferencePageView {
  readonly brandName: string;
  readonly shows: string;
  readonly urlscanResultUrl: string;
}

export interface VisualCheckView {
  readonly isMatch: boolean;
  readonly verdict: VisualVerdict;
  readonly heading: string;
  readonly closestBrandName: string;
  readonly similarityText: string;
  readonly similarityLabel: string;
  readonly neededText: string;
  readonly gapText: string;
  readonly neededSentence: string;
  readonly rows: readonly SimilarityDotRow[];
  readonly otherBrandCount: number;
  readonly otherBrandsText: string | null;
  readonly axis: SimilarityAxis;
  readonly rules: readonly MatchRuleRow[];
  readonly referencePage: ReferencePageView | null;
  readonly checkedAt: string;
  readonly matcherVersion: string;
  readonly resemblanceMap: ResemblanceMapView | null;
}

/** The brand our screenshot looks like and how similar it is, for the Evidence list. */
export interface ScreenshotMatch {
  readonly brandName: string;
  readonly similarityText: string;
}

export type MatchRuleKind = 'min_similarity' | 'over_unbranded' | 'over_next_brand';
export type VisualVerdict = 'brand' | 'default_page' | 'none';
export type MatchRuleState = 'met' | 'missed' | 'not_applicable';
export type VisualCheckStatus =
  | { readonly kind: 'checked'; readonly check: VisualCheckView }
  | { readonly kind: 'not_checked' }
  | {
      readonly kind: 'brand_match_only';
      readonly brandName: string | null;
      readonly similarityText: string | null;
    }
  | { readonly kind: 'no_screenshot' };
