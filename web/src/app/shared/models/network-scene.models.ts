import type { RiskLevel, SignalKind } from './site-data.models';
import type { NetworkNode } from './network-model.models';
/** A node as drawn, in layout units: the world transform puts it on the stage. */
export interface SceneNode {
  readonly id: string;
  readonly kind: NetworkNode['kind'];
  readonly riskLevel: RiskLevel | null;
  readonly signalKind: SignalKind | null;
  readonly x: number;
  readonly y: number;
  readonly radius: number;
  readonly diamond: string | null;
  readonly countText: string | null;
  readonly countSize: number;
}

/**
 * A dot running along a tie, out from the focus: the tie as a path in layout units, which the dot
 * travels as a dash of its stroke, so it stays on the line whatever the camera does.
 */
export interface SceneFlow {
  readonly key: string;
  readonly path: string;
  readonly delayMilliseconds: number;
}

export type NodeState = 'focus' | 'lit';
