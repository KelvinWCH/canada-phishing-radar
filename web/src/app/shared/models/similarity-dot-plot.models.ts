/** One row of the plot: a label, a dot and the value printed beside it. */
export interface SimilarityDotRow {
  readonly key: string;
  readonly label: string;
  readonly kind: SimilarityDotKind;
  readonly similarityText: string;
  readonly position: number;
  readonly detail: string;
}

export interface SimilarityTick {
  readonly value: number;
  readonly position: number;
  readonly text: string;
}

/** The axis: its ticks, and where the similarity a match needed sits on it. */
export interface SimilarityAxis {
  readonly ticks: readonly SimilarityTick[];
  readonly neededPosition: number;
  readonly gapStart: number;
  readonly gapEnd: number;
}

export type SimilarityDotKind = 'closest' | 'brand' | 'unbranded' | 'default_page';
export type LabelAlignment = 'is-centred' | 'is-left' | 'is-right';
