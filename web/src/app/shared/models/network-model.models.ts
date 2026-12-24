import type {
  CandidateRecord,
  GraphFile,
  MatchKind,
  RiskLevel,
  SignalKind,
} from './site-data.models';
export interface NetworkNode {
  readonly id: string;
  readonly kind: NetworkNodeKind;
  readonly label: string;
  readonly brandId: string | null;
  readonly campaignId: string | null;
  readonly siteName: string | null;
  readonly riskLevel: RiskLevel | null;
  readonly riskScore: number | null;
  readonly signalKind: SignalKind | null;
  readonly revealAt: number;
  readonly memberCount: number;
}

/**
 * A name the certificate stream's lookalike filter just flagged (live.json), as the map draws it
 * until a publish scores it: no risk level, no score, no campaign yet.
 */
export interface NetworkSighting {
  readonly id: string;
  readonly label: string;
  readonly brandId: string;
  readonly brandName: string;
  readonly matchKind: MatchKind;
  readonly seenAt: number;
  readonly isFresh: boolean;
}

/** What the certificate stream is doing, for the map's status line: live with its rate, or not. */
export interface NetworkLiveStatus {
  readonly kind: 'connecting' | 'live' | 'paused';
  readonly text: string;
  readonly rateText: string | null;
}

/** A line from a candidate to its brand's hub (a spoke) or to a signal it shares. */
export interface NetworkLink {
  readonly key: string;
  readonly candidateId: string;
  readonly targetId: string;
  readonly kind: 'brand' | 'signal';
}

export interface NetworkModel {
  readonly nodes: readonly NetworkNode[];
  readonly links: readonly NetworkLink[];
  readonly candidateCount: number;
  readonly publishedCount: number;
  readonly omittedCount: number;
  readonly brandCount: number;
  readonly signalCount: number;
  readonly campaignCount: number;
  readonly sightings: readonly NetworkSighting[];
  readonly firstSeenAt: number;
  readonly lastSeenAt: number;
}

export interface NetworkSource {
  readonly graph: GraphFile | null;
  readonly candidates: readonly CandidateRecord[] | null;
  readonly scope: NetworkScope;
  readonly sightings?: readonly NetworkSighting[];
}

export interface DrawnCandidate {
  readonly id: string;
  readonly label: string;
  readonly brandId: string | null;
  readonly brandName: string | null;
  readonly campaignId: string | null;
  readonly siteName: string | null;
  readonly riskLevel: RiskLevel | null;
  readonly riskScore: number | null;
  readonly revealAt: number;
}

export interface PublishedCandidate extends DrawnCandidate {
  readonly hasPhishingSigns: boolean | null;
}

export interface HubMember {
  readonly brandName: string | null;
  readonly revealAt: number;
}

export type NetworkScope = 'signal' | 'all';
export type NetworkNodeKind = 'brand' | 'candidate' | 'signal' | 'sighting' | 'bundle';
