import type { LayoutCircle, StageBox, StagePoint, StageSize } from './graph-camera.models';

export interface NetworkTidyOptions {
  readonly view: StageSize;
  readonly room: number;
  readonly maxScale: number;
  readonly badgeMinPx: number;
  readonly badgeMaxPx: number;
  readonly obstacles: readonly StageBox[];
  readonly frame: readonly LayoutCircle[] | null;
}

export interface TidiedNetwork {
  readonly positions: Map<string, StagePoint>;
  readonly frame: readonly LayoutCircle[];
  readonly minNodeFit: number;
}

export interface TidyHub {
  readonly id: string;
  readonly startX: number;
  readonly startY: number;
  readonly homeX: number;
  readonly homeY: number;
  readonly radius: number;
  readonly halfWidth: number;
  clusterArea: number;
  x: number;
  y: number;
}

export interface TidyDot {
  readonly id: string;
  readonly startX: number;
  readonly startY: number;
  readonly radius: number;
  readonly hubs: TidyHub[];
  x: number;
  y: number;
}
