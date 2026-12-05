import type { MatchKind, RiskLevel, SignalKind } from './site-data.models';
import type { StagePoint } from './graph-camera.models';
import type { NetworkNode } from './network-model.models';
/** The links around each node, both ways. */
export interface NetworkIndex {
  readonly nodeById: ReadonlyMap<string, NetworkNode>;
  readonly neighbourIdsById: ReadonlyMap<string, readonly string[]>;
}

/** What a focus lights: the focused node, the nodes around it, and the links between them. */
export interface LitSet {
  readonly focusId: string;
  readonly nodeIds: ReadonlySet<string>;
  readonly linkKeys: ReadonlySet<string>;
}

export interface SignalSummary {
  readonly id: string;
  readonly label: string;
  readonly signalKind: SignalKind | null;
  readonly memberCount: number;
}

export interface MemberSummary {
  readonly id: string;
  readonly label: string;
  readonly riskLevel: RiskLevel | null;
  readonly riskScore: number | null;
}

/** A drawn node's spot on the stage and its radius there, for finding what the pointer is over. */
export interface DrawnNode {
  readonly id: string;
  readonly kind: NetworkNode['kind'];
  readonly point: StagePoint;
  readonly radius: number;
}

/** One name in the strip along the map's bottom: the newest published names. */
export interface NewestRow {
  readonly id: string;
  readonly label: string;
  readonly riskLevel: RiskLevel | null;
  readonly brandName: string | null;
  readonly seenAgo: string;
}

/** One brand in the map's brands list: its hub, and how many of its names the map holds. */
export interface BrandIndexRow {
  readonly id: string;
  readonly brandId: string;
  readonly monogram: string;
  readonly label: string;
  readonly count: number;
  readonly share: number;
}

/** How layout units land on the stage: a layout point p is drawn at p × scale + (x, y). */
export interface WorldTransform {
  readonly scale: number;
  readonly x: number;
  readonly y: number;
}

/** A brand hub's label to place: its text, and its hub's centre and radius on the stage. */
export interface HubLabelInput {
  readonly id: string;
  readonly text: string;
  readonly point: StagePoint;
  readonly radius: number;
}

/** Where a hub's label goes (its top middle), and whether it is hidden as crowded. */
export interface PlacedHubLabel {
  readonly id: string;
  readonly x: number;
  readonly y: number;
  readonly isCrowded: boolean;
}

/**
 * A tie a flow dot runs along: out from the focus (hop 0), then on from where it arrived (hop 1).
 */
export interface FlowLink {
  readonly key: string;
  readonly from: StagePoint;
  readonly to: StagePoint;
  readonly hop: 0 | 1;
}

/** One labelled part of a signal's value, such as the registrar of a registrar pattern. */
export interface SignalValuePart {
  readonly label: string;
  readonly value: string;
}

export type NetworkReadout =
  | {
      readonly kind: 'summary';
      readonly candidateCount: number;
      readonly brandCount: number;
      readonly campaignCount: number;
      readonly signalCount: number;
      readonly omittedCount: number;
      readonly topSignals: readonly SignalSummary[];
    }
  | {
      readonly kind: 'candidate';
      readonly id: string;
      readonly label: string;
      readonly riskLevel: RiskLevel | null;
      readonly riskScore: number | null;
      readonly brandId: string | null;
      readonly brandName: string | null;
      readonly campaignId: string | null;
      readonly revealAt: number;
      readonly signals: readonly SignalSummary[];
      readonly linkedCount: number;
      readonly linked: readonly MemberSummary[];
    }
  | {
      readonly kind: 'sighting';
      readonly id: string;
      readonly label: string;
      readonly brandId: string | null;
      readonly brandName: string | null;
      readonly matchKind: MatchKind | null;
      readonly seenAt: number;
    }
  | {
      readonly kind: 'brand';
      readonly id: string;
      readonly brandId: string;
      readonly label: string;
      readonly candidateCount: number;
      readonly sightingCount: number;
      readonly highCount: number;
      readonly linkedCount: number;
      readonly members: readonly MemberSummary[];
    }
  | {
      readonly kind: 'signal';
      readonly id: string;
      readonly label: string;
      readonly signalKind: SignalKind | null;
      readonly members: readonly MemberSummary[];
      readonly memberCount: number;
    };
