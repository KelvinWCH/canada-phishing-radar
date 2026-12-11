import type { RiskLevel } from '../../shared/models/site-data.models';
import type { SharedFact } from '../../shared/models/shared-evidence.models';

export type ConnectionHubKind =
  { readonly source: 'campaign' } | { readonly source: 'record'; readonly fact: SharedFact };

/** Where a hub's row links: the candidate list filtered to a record's names, or the map. */
export interface ConnectionHubLink {
  readonly path: string;
  readonly queryParams: Readonly<Record<string, string>>;
}

/** A point on the stage, in stage units (about a pixel each at the stage's own width). */
export interface StagePosition {
  readonly x: number;
  readonly y: number;
}

/** One value this candidate shares, with the other candidates that share it round it. */
export interface ConnectionHub {
  readonly id: string;
  readonly kind: ConnectionHubKind;
  readonly label: string;
  readonly valueText: string | null;
  readonly icon: string;
  readonly otherCount: number;
  readonly othersText: string;
  readonly link: ConnectionHubLink;
  readonly position: StagePosition;
  readonly halfSize: number;
  readonly diamondPath: string;
  readonly labelLeftPercent: number;
  readonly labelTopPercent: number;
  readonly stageLabel: string;
}

/** Another candidate that shares at least one hub's value with this one. */
export interface ConnectedName {
  readonly candidateId: string;
  readonly displayDomainName: string;
  readonly riskLevel: RiskLevel;
  readonly scoreText: string;
  readonly hubIds: readonly string[];
  readonly position: StagePosition;
  readonly radius: number;
}

export interface ConnectionsGraphView {
  readonly title: string;
  readonly stageWidth: number;
  readonly stageHeight: number;
  readonly center: StagePosition & { readonly radius: number; readonly riskLevel: RiskLevel };
  readonly hubs: readonly ConnectionHub[];
  readonly names: readonly ConnectedName[];
  readonly spokePath: string;
  readonly crossTiePath: string;
  readonly limitText: string | null;
  readonly levelSummary: string;
}
