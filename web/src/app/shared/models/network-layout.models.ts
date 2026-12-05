import type { StagePoint } from './graph-camera.models';
import type { NetworkNodeKind } from './network-model.models';
export interface Body {
  readonly index: number;
  readonly id: string;
  readonly kind: NetworkNodeKind;
  readonly radius: number;
  readonly charge: number;
  readonly mobility: number;
  x: number;
  y: number;
  vx: number;
  vy: number;
  isHeld: boolean;
}

export interface Spring {
  readonly source: Body;
  readonly target: Body;
  readonly length: number;
  readonly strength: number;
}

export interface NetworkLayoutOptions {
  readonly previous?: ReadonlyMap<string, StagePoint> | null;
  readonly aspectRatio?: number;
}

export type CellKey = number;
