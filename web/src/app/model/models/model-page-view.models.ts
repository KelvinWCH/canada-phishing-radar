import type { RiskLevel, ScoreSignalKind } from '../../shared/models/site-data.models';

/** One level's cut-offs, with how many names sit at it in the latest publish. */
export interface ScoreLevelRow {
  readonly level: RiskLevel;
  readonly rangeText: string;
  /** What the level means: "likely phishing". */
  readonly meaning: string;
  readonly countText: string | null;
}

/** One score adjustment in a worked example, with how far it moved the score at that point. */
export interface WorkedAdjustment {
  readonly kind: ScoreSignalKind;
  readonly label: string;
  readonly direction: 'raises' | 'lowers';
  readonly changeText: string;
  readonly detail: string | null;
  readonly fromText: string;
  readonly toText: string;
  readonly pushText: string;
}

/** One of the name model's own reasons for a name's score: "2 hyphens", "+0.81" in log-odds. */
export interface WorkedReason {
  readonly label: string;
  readonly direction: 'raises' | 'lowers';
  readonly contributionText: string;
}

/**
 * A sum a reader can check: a name score, its adjustments and the score they give, as rounded
 * numbers that add up ("0.14 + 0.52 + 0.24 = 0.90"), with the level it lands at.
 */
export interface WorkedExample {
  readonly candidateId: string | null;
  readonly displayDomainName: string | null;
  readonly nameScoreText: string;
  readonly nameLogOddsText: string;
  readonly nameReasons: readonly WorkedReason[];
  readonly adjustments: readonly WorkedAdjustment[];
  readonly scoreText: string;
  readonly scoreLogOddsText: string;
  readonly level: RiskLevel;
  readonly nameScore: number;
  readonly score: number;
}

/** "How a name gets its score": name score plus adjustments gives the score, then the levels. */
export interface ScoreStepsView {
  readonly factsText: string;
  readonly levels: readonly ScoreLevelRow[];
  readonly unavailableText: string | null;
  readonly example: WorkedExample | null;
  readonly cutOffs: { readonly medium: number; readonly high: number } | null;
}

/** One figure of "How often it is right", in words. */
export interface AccuracyFigure {
  readonly key: 'precision' | 'recall' | 'ranking' | 'training';
  readonly value: string;
  readonly label: string;
  readonly note: string;
}

/** One feature of the name model, with its share of the model's weight. */
export interface FeatureRow {
  readonly key: string;
  readonly label: string;
  readonly group: string | null;
  readonly description: string | null;
  readonly barPercent: number;
  readonly shareText: string;
}

export interface FeaturesView {
  readonly rows: readonly FeatureRow[];
  readonly firstShownCount: number;
  readonly expandText: string;
  readonly collapseText: string;
  readonly introText: string;
}

/** A captured page the image model matched to a brand. */
export interface ImageMatchExample {
  readonly candidateId: string;
  readonly displayDomainName: string;
  readonly brandName: string;
  readonly similarityText: string;
}

/** What the image model (CLIP) makes of the published screenshots right now. */
export interface ImageModelView {
  readonly matchedText: string;
  readonly capturedText: string;
  readonly brandsText: string;
  readonly examples: readonly ImageMatchExample[];
}

/** Everything the Model page shows about a trained model. */
export interface ModelPageView {
  readonly meta: readonly string[];
  readonly steps: ScoreStepsView;
  readonly figures: readonly AccuracyFigure[];
  readonly features: FeaturesView;
}
