import type { RiskLevel, SignalKind } from './site-data.models';
import type { GraphCamera, StagePoint } from './graph-camera.models';
export interface PulseRing {
  readonly id: string;
  readonly left: number;
  readonly top: number;
  readonly diameter: number;
  readonly riskLevel: RiskLevel | null;
  readonly delayMilliseconds: number;
  readonly isArrival: boolean;
}

export interface HubLabel {
  readonly id: string;
  readonly text: string;
  readonly brandId: string;
  readonly monogram: string;
  readonly badgeTranslate: string;
  readonly badgeSize: number;
  readonly monogramSize: number;
  readonly countText: string;
  readonly countNoun: string;
  readonly translate: string;
  readonly isCrowded: boolean;
}

export interface FocusChip {
  readonly kind: 'candidate' | 'signal' | 'sighting' | 'bundle';
  readonly label: string;
  readonly riskLevel: RiskLevel | null;
  readonly riskScore: number | null;
  readonly signalKind: SignalKind | null;
  readonly memberCount: number;
  readonly translate: string;
  readonly isFlipped: boolean;
}

export interface ArrivalCallout {
  readonly id: string;
  readonly label: string;
  readonly brandName: string;
  readonly translate: string;
  readonly isFlipped: boolean;
}

export interface PointerGesture {
  readonly pointerId: number;
  readonly start: StagePoint;
  readonly press: Press;
  readonly startCamera: GraphCamera;
  hasMoved: boolean;
}

export interface PinchGesture {
  readonly startDistance: number;
  readonly startMiddle: StagePoint;
  readonly startCamera: GraphCamera;
}

export interface Glide {
  readonly from: ReadonlyMap<string, StagePoint>;
  readonly to: ReadonlyMap<string, StagePoint>;
  frame: number;
}

export interface CameraEase {
  readonly from: GraphCamera;
  readonly to: GraphCamera;
  frame: number;
}

export type RevealState = 'waiting' | 'revealing' | 'done' | 'replaying' | 'paused';
export type NodeState = 'focus' | 'lit';
export type NetworkVariant = 'embedded' | 'map';
export type Press =
  { readonly kind: 'node'; readonly id: string } | { readonly kind: 'background' };
