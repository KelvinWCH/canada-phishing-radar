export type PipelineNodeId =
  | 'certificates'
  | 'reported'
  | 'filter'
  | 'candidates'
  | 'score'
  | 'queue'
  | 'sandbox'
  | 'brand_match'
  | 'lookups'
  | 'details'
  | 'second_look'
  | 'campaigns'
  | 'final_score'
  | 'site';

export type PipelineStepIndex = 0 | 1 | 2 | 3 | 4;

export type PipelineNodeKind = 'source' | 'process' | 'model' | 'isolated' | 'store';

/** One box: its step, its words and what it does, in the reader's words. */
export interface PipelineNodeSpec {
  readonly id: PipelineNodeId;
  readonly step: PipelineStepIndex;
  readonly kind: PipelineNodeKind;
  readonly title: string;
  readonly subtitle: string | null;
  readonly tip: string;
  readonly tools: readonly string[];
}

/** A connector: the box it leaves and the box it points at. */
export interface PipelineEdgeSpec {
  readonly from: PipelineNodeId;
  readonly to: PipelineNodeId;
}

/** Where a box sits in one layout, in that layout's own pixels. */
export interface NodePlacement {
  readonly x: number;
  readonly y: number;
  readonly width: number;
  readonly height: number;
}

export type EdgePoints = readonly (readonly [number, number])[];

/** One step's stretch of a layout: a column on a wide screen, a row on a narrow one. */
export interface StepBand {
  readonly start: number;
  readonly size: number;
}

/** One way of drawing the diagram: wide, read left to right, or tall, read top to bottom. */
export interface DiagramLayout {
  readonly id: 'wide' | 'tall';
  readonly width: number;
  readonly height: number;
  readonly nodes: Readonly<Record<PipelineNodeId, NodePlacement>>;
  readonly edges: Readonly<Record<string, EdgePoints>>;
  readonly bands: readonly StepBand[];
}

/** A connector the reader's path lights at a step, and when it fades in after the step opens. */
export interface StepTrail {
  readonly edgeId: string;
  readonly delaySeconds: number;
}

/**
 * A lit connector: whether it lit at the step on show (it fades in) or before (it is already on).
 */
export interface LitEdge extends StepTrail {
  readonly isNew: boolean;
}

/** A box as drawn for the current step. */
export interface DrawnNode extends PipelineNodeSpec, NodePlacement {
  readonly state: 'current' | 'passed' | 'ahead';
  readonly caption: string | null;
  readonly label: string;
}

/** The box the pointer or keyboard is on, with where its details card goes. */
export interface DiagramTip {
  readonly id: PipelineNodeId;
  readonly title: string;
  readonly text: string;
  readonly stepText: string;
  readonly captionText: string | null;
  readonly fromText: string | null;
  readonly toText: string | null;
  readonly tools: readonly string[];
  readonly hintText: string | null;
  readonly x: number;
  readonly y: number;
  readonly isAbove: boolean;
}
