import type {
  CampaignRecord,
  CandidateRecord,
  GraphFile,
  RiskLevel,
  SignalKind,
} from '../shared/models/site-data.models';
import type { SharedFact } from '../shared/models/shared-evidence.models';
import { formatCount, formatScore } from '../shared/formats/number-format';
import { isSharingFact, readSharedValue } from '../shared/views/shared-evidence';
import {
  CONNECTION_CAMPAIGN_ICON,
  CONNECTION_CAMPAIGN_LABEL,
  CONNECTION_CAMPAIGN_STAGE_LABEL,
  CONNECTION_RECORD_FACT_ORDER,
  CONNECTION_RECORD_ICONS,
  CONNECTION_RECORD_LABELS,
  CONNECTION_RECORD_STAGE_LABELS,
  CONNECTION_SIGNAL_KIND_NAMES,
  CONNECTION_SIGNAL_KIND_ORDER,
  CONNECTIONS_STAGE_MAX_HEIGHT,
  CONNECTIONS_STAGE_MIN_HEIGHT,
  CONNECTIONS_STAGE_WIDTH,
  MAX_CONNECTED_NAMES,
} from './constants/connections-graph-view.constants';
import type {
  ConnectedName,
  ConnectionHub,
  ConnectionHubKind,
  ConnectionHubLink,
  ConnectionsGraphView,
  StagePosition,
} from './models/connections-graph-view.models';

/** A hub before it has a place: what it is and which other candidates share it. */
interface HubDraft {
  readonly id: string;
  readonly kind: ConnectionHubKind;
  readonly label: string;
  readonly stageWord: string;
  readonly valueText: string | null;
  readonly icon: string;
  readonly memberIds: ReadonlySet<string>;
  readonly link: ConnectionHubLink;
}

/** Where the clusters go at one pitch (the room each dot takes), and the stage that holds them. */
interface Arrangement {
  readonly pitch: number;
  readonly spread: number;
  readonly stageHeight: number;
  readonly center: StagePosition;
  readonly clusterCenters: readonly StagePosition[];
  readonly clusterRadii: readonly number[];
}

/** One way to lay the clusters out at one pitch, and how far it overflows the stage. */
interface Fit {
  readonly pitch: number;
  readonly centers: readonly StagePosition[];
  readonly radii: readonly number[];
  readonly bounds: Bounds;
  readonly overflow: number;
}

/** A box in stage units. */
interface Bounds {
  readonly left: number;
  readonly top: number;
  readonly right: number;
  readonly bottom: number;
}

const GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5));
const FULL_TURN = Math.PI * 2;

const CENTER_RADIUS = 7;
const CENTER_RING_GAP = 4;
const SPOKE_GAP = 26;
const CLUSTER_GAP = 12;

const MAX_PITCH = 16;
const MIN_PITCH = 3.6;
const PITCH_STEP = 0.9;
const SUNFLOWER_SPREAD = 0.56;
const DIAMOND_CLEARANCE = 1.5;
const DOT_RADIUS_SHARE = 0.24;
const DOT_RADIUS_SHARE_PER_SCORE = 0.14;
const MIN_DIAMOND_HALF_SIZE = 4.5;
const DIAMOND_HALF_SIZE_SHARE = 0.46;

const LABEL_HEIGHT = 15;
const LABEL_GAP = 3;
const LABEL_HALF_WIDTH = 56;
const STAGE_PADDING_X = 10;
const STAGE_PADDING_Y = 8;

const RING_TURN_STEPS = 12;

const LEVEL_ORDER: readonly RiskLevel[] = ['high', 'medium', 'low'];

function round(value: number): number {
  return Math.round(value * 10) / 10;
}

function plural(count: number, singular: string, pluralForm: string): string {
  return `${formatCount(count)} ${count === 1 ? singular : pluralForm}`;
}

function describeRecordValue(candidate: CandidateRecord, fact: SharedFact): string | null {
  switch (fact) {
    case 'registrar':
      return candidate.registration?.registrar ?? null;
    case 'asn': {
      const hosting = candidate.hosting;
      if (hosting === null) {
        return null;
      }
      const parts = [hosting.asn_name, hosting.asn === null ? null : `AS${hosting.asn.toString()}`];
      const known = parts.filter((part): part is string => part !== null && part !== '');
      return known.length === 0 ? null : known.join(' · ');
    }
    case 'page_title': {
      const title = candidate.page?.title ?? null;
      return title === null ? null : `“${title}”`;
    }
  }
}

function findRecordHubs(
  candidate: CandidateRecord,
  candidates: readonly CandidateRecord[],
): HubDraft[] {
  return CONNECTION_RECORD_FACT_ORDER.flatMap((fact): HubDraft[] => {
    if (readSharedValue(candidate, fact) === null) {
      return [];
    }
    const memberIds = new Set(
      candidates
        .filter((other) => isSharingFact(candidate, other, fact))
        .map((other) => other.candidate_id),
    );
    if (memberIds.size === 0) {
      return [];
    }
    return [
      {
        id: `record:${fact}`,
        kind: { source: 'record', fact },
        label: CONNECTION_RECORD_LABELS[fact],
        stageWord: CONNECTION_RECORD_STAGE_LABELS[fact],
        valueText: describeRecordValue(candidate, fact),
        icon: CONNECTION_RECORD_ICONS[fact],
        memberIds,
        link: { path: '/', queryParams: { focus: candidate.candidate_id } },
      },
    ];
  });
}

function describeTieKinds(
  candidateId: string,
  campaign: CampaignRecord,
  graph: GraphFile | null,
): string | null {
  const kinds = new Set<SignalKind>(
    (graph?.edges ?? [])
      .filter((edge) => edge.source === candidateId || edge.target === candidateId)
      .map((edge) => edge.kind),
  );
  if (kinds.size === 0) {
    for (const signal of campaign.shared_signals) {
      kinds.add(signal.kind);
    }
  }
  const names = CONNECTION_SIGNAL_KIND_ORDER.filter((kind) => kinds.has(kind)).map(
    (kind) => CONNECTION_SIGNAL_KIND_NAMES[kind],
  );
  const last = names.pop();
  if (last === undefined) {
    return null;
  }
  const text = names.length === 0 ? last : `${names.join(', ')} and ${last}`;
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function findCampaignHub(
  candidate: CandidateRecord,
  campaign: CampaignRecord | null,
  candidates: readonly CandidateRecord[],
  graph: GraphFile | null,
): HubDraft | null {
  if (campaign === null) {
    return null;
  }
  const listedIds = new Set(candidates.map((other) => other.candidate_id));
  const memberIds = new Set(
    campaign.candidate_ids.filter((id) => id !== candidate.candidate_id && listedIds.has(id)),
  );
  if (memberIds.size === 0) {
    return null;
  }
  return {
    id: 'campaign',
    kind: { source: 'campaign' },
    label: CONNECTION_CAMPAIGN_LABEL,
    stageWord: CONNECTION_CAMPAIGN_STAGE_LABEL,
    valueText: describeTieKinds(candidate.candidate_id, campaign, graph),
    icon: CONNECTION_CAMPAIGN_ICON,
    memberIds,
    link: { path: '/', queryParams: { focus: candidate.candidate_id } },
  };
}

function findDotRadius(score: number, pitch: number): number {
  return pitch * (DOT_RADIUS_SHARE + DOT_RADIUS_SHARE_PER_SCORE * Math.min(1, Math.max(0, score)));
}

function findDiamondHalfSize(pitch: number): number {
  return Math.max(MIN_DIAMOND_HALF_SIZE, pitch * DIAMOND_HALF_SIZE_SHARE);
}

function findSunflowerHole(pitch: number): number {
  const firstRadius = findDiamondHalfSize(pitch) + findDotRadius(1, pitch) + DIAMOND_CLEARANCE;
  return (firstRadius / (pitch * SUNFLOWER_SPREAD)) ** 2;
}

/** How far a sunflower of `count` dots reaches from its middle, its widest dots included. */
export function findClusterRadius(count: number, pitch: number): number {
  if (count === 0) {
    return findDiamondHalfSize(pitch) + DIAMOND_CLEARANCE;
  }
  return (
    pitch * SUNFLOWER_SPREAD * Math.sqrt(count - 1 + findSunflowerHole(pitch)) +
    findDotRadius(1, pitch)
  );
}

function arrangeRing(
  radii: readonly number[],
  turn: number,
): { readonly angles: number[]; readonly distances: number[] } {
  const [firstRadius] = radii;
  if (radii.length === 1 && firstRadius !== undefined) {
    return { angles: [turn], distances: [CENTER_RADIUS + SPOKE_GAP + firstRadius] };
  }
  let gap = SPOKE_GAP;
  let distances = radii.map((radius) => CENTER_RADIUS + gap + radius);
  let widths = radii.map((radius, index) =>
    findAngularWidth(radius, distances[index] ?? CENTER_RADIUS + gap + radius),
  );
  for (let attempt = 0; attempt < 80 && sum(widths) > FULL_TURN; attempt += 1) {
    gap = gap * 1.12 + 2;
    distances = radii.map((radius) => CENTER_RADIUS + gap + radius);
    widths = radii.map((radius, index) =>
      findAngularWidth(radius, distances[index] ?? CENTER_RADIUS + gap + radius),
    );
  }
  const spare = Math.max(0, FULL_TURN - sum(widths)) / radii.length;
  const angles: number[] = [];
  let angle = turn;
  widths.forEach((width, index) => {
    if (index > 0) {
      angle += ((widths[index - 1] ?? 0) + width) / 2 + spare;
    }
    angles.push(angle);
  });
  return { angles, distances };
}

function findAngularWidth(radius: number, distance: number): number {
  return 2 * Math.asin(Math.min(1, (radius + CLUSTER_GAP / 2) / distance));
}

function sum(values: readonly number[]): number {
  return values.reduce((total, value) => total + value, 0);
}

function findBounds(centers: readonly StagePosition[], radii: readonly number[]): Bounds {
  const reach = CENTER_RADIUS + CENTER_RING_GAP + 1;
  let bounds: Bounds = { left: -reach, top: -reach, right: reach, bottom: reach };
  centers.forEach((center, index) => {
    const radius = radii[index] ?? 0;
    const halfWidth = Math.max(radius, LABEL_HALF_WIDTH);
    bounds = {
      left: Math.min(bounds.left, center.x - halfWidth),
      right: Math.max(bounds.right, center.x + halfWidth),
      top: Math.min(bounds.top, center.y - radius - LABEL_GAP - LABEL_HEIGHT),
      bottom: Math.max(bounds.bottom, center.y + radius),
    };
  });
  return bounds;
}

function isBetterFit(fit: Fit, other: Fit): boolean {
  const isFitting = fit.overflow <= 1;
  if (isFitting !== other.overflow <= 1) {
    return isFitting;
  }
  return isFitting
    ? fit.bounds.bottom - fit.bounds.top < other.bounds.bottom - other.bounds.top - 0.5
    : fit.overflow < other.overflow;
}

function tryPitch(clusterSizes: readonly number[], pitch: number): Fit {
  const availableWidth = CONNECTIONS_STAGE_WIDTH - STAGE_PADDING_X * 2;
  const availableHeight = CONNECTIONS_STAGE_MAX_HEIGHT - STAGE_PADDING_Y * 2;
  const radii = clusterSizes.map((size) => findClusterRadius(size, pitch));
  const fitAt = (step: number): Fit => {
    const { angles, distances } = arrangeRing(radii, (step / RING_TURN_STEPS) * Math.PI);
    const centers = angles.map((angle, index) => ({
      x: Math.cos(angle) * (distances[index] ?? 0),
      y: Math.sin(angle) * (distances[index] ?? 0),
    }));
    const bounds = findBounds(centers, radii);
    const overflow = Math.max(
      (bounds.right - bounds.left) / availableWidth,
      (bounds.bottom - bounds.top) / availableHeight,
    );
    return { pitch, centers, radii, bounds, overflow };
  };
  let best = fitAt(0);
  for (let step = 1; step < RING_TURN_STEPS; step += 1) {
    const fit = fitAt(step);
    if (isBetterFit(fit, best)) {
      best = fit;
    }
  }
  return best;
}

/**
 * Lays the clusters out at the largest pitch that fits the stage's width and greatest height,
 * turning the ring to the start angle that fits best.
 */
export function arrangeClusters(clusterSizes: readonly number[]): Arrangement {
  let fit = tryPitch(clusterSizes, MAX_PITCH);
  while (fit.overflow > 1 && fit.pitch * PITCH_STEP >= MIN_PITCH) {
    fit = tryPitch(clusterSizes, fit.pitch * PITCH_STEP);
  }
  const shrink = fit.overflow > 1 ? 1 / fit.overflow : 1;
  const boundsHeight = (fit.bounds.bottom - fit.bounds.top) * shrink;
  const stageHeight = Math.round(
    Math.min(
      CONNECTIONS_STAGE_MAX_HEIGHT,
      Math.max(CONNECTIONS_STAGE_MIN_HEIGHT, boundsHeight + STAGE_PADDING_Y * 2),
    ),
  );
  const offsetX = CONNECTIONS_STAGE_WIDTH / 2 - ((fit.bounds.left + fit.bounds.right) / 2) * shrink;
  const offsetY = stageHeight / 2 - ((fit.bounds.top + fit.bounds.bottom) / 2) * shrink;
  return {
    pitch: fit.pitch,
    spread: fit.pitch * SUNFLOWER_SPREAD * shrink,
    stageHeight,
    center: { x: round(offsetX), y: round(offsetY) },
    clusterCenters: fit.centers.map((center) => ({
      x: round(center.x * shrink + offsetX),
      y: round(center.y * shrink + offsetY),
    })),
    clusterRadii: fit.radii.map((radius) => radius * shrink),
  };
}

function diamondPath(center: StagePosition, halfSize: number): string {
  const { x, y } = center;
  const size = round(halfSize);
  return `M${round(x).toString()} ${round(y - size).toString()}L${round(x + size).toString()} ${round(y).toString()}L${round(x).toString()} ${round(y + size).toString()}L${round(x - size).toString()} ${round(y).toString()}Z`;
}

function linePath(from: StagePosition, to: StagePosition): string {
  return `M${round(from.x).toString()} ${round(from.y).toString()}L${round(to.x).toString()} ${round(to.y).toString()}`;
}

function describeLevels(names: readonly ConnectedName[]): string {
  const parts = LEVEL_ORDER.flatMap((level) => {
    const count = names.filter((name) => name.riskLevel === level).length;
    return count === 0 ? [] : [`${formatCount(count)} ${level}`];
  });
  return parts.join(', ');
}

/**
 * The connected names round what they share, or null when this candidate shares no campaign or
 * record with any other.
 */
export function buildConnectionsGraph(input: {
  readonly candidate: CandidateRecord;
  readonly candidates: readonly CandidateRecord[];
  readonly campaign: CampaignRecord | null;
  readonly graph: GraphFile | null;
}): ConnectionsGraphView | null {
  const { candidate, candidates } = input;
  const campaignHub = findCampaignHub(candidate, input.campaign, candidates, input.graph);
  const hubs = [
    ...(campaignHub === null ? [] : [campaignHub]),
    ...findRecordHubs(candidate, candidates),
  ];
  if (hubs.length === 0) {
    return null;
  }
  const connectedIds = new Set(hubs.flatMap((hub) => [...hub.memberIds]));
  const others = candidates
    .filter((other) => connectedIds.has(other.candidate_id))
    .sort(
      (first, second) =>
        second.risk_score - first.risk_score ||
        first.candidate_id.localeCompare(second.candidate_id),
    )
    .slice(0, MAX_CONNECTED_NAMES);

  const hubIdsByName = new Map(
    others.map((other) => [
      other.candidate_id,
      hubs.filter((hub) => hub.memberIds.has(other.candidate_id)).map((hub) => hub.id),
    ]),
  );
  const membersByHub = new Map<string, CandidateRecord[]>(hubs.map((hub) => [hub.id, []]));
  for (const other of others) {
    const [homeId] = hubIdsByName.get(other.candidate_id) ?? [];
    if (homeId !== undefined) {
      membersByHub.get(homeId)?.push(other);
    }
  }

  const arrangement = arrangeClusters(hubs.map((hub) => membersByHub.get(hub.id)?.length ?? 0));
  const { pitch, spread, stageHeight, center } = arrangement;
  const hole = findSunflowerHole(pitch);
  const positionByHub = new Map<string, StagePosition>();
  const names: ConnectedName[] = [];
  hubs.forEach((hub, hubIndex) => {
    const hubCenter = arrangement.clusterCenters[hubIndex] ?? center;
    positionByHub.set(hub.id, hubCenter);
    const facing = Math.atan2(hubCenter.y - center.y, hubCenter.x - center.x);
    (membersByHub.get(hub.id) ?? []).forEach((other, index) => {
      const distance = spread * Math.sqrt(index + hole);
      const angle = facing + Math.PI + index * GOLDEN_ANGLE;
      names.push({
        candidateId: other.candidate_id,
        displayDomainName: other.display_domain_name,
        riskLevel: other.risk_level,
        scoreText: formatScore(other.risk_score),
        hubIds: hubIdsByName.get(other.candidate_id) ?? [hub.id],
        position: {
          x: round(hubCenter.x + Math.cos(angle) * distance),
          y: round(hubCenter.y + Math.sin(angle) * distance),
        },
        radius: round(findDotRadius(other.risk_score, pitch)),
      });
    });
  });

  const viewHubs = hubs.map((hub, hubIndex): ConnectionHub => {
    const position = positionByHub.get(hub.id) ?? center;
    const radius = arrangement.clusterRadii[hubIndex] ?? 0;
    const otherCount = hub.memberIds.size;
    return {
      id: hub.id,
      kind: hub.kind,
      label: hub.label,
      valueText: hub.valueText,
      icon: hub.icon,
      otherCount,
      othersText: plural(otherCount, 'other', 'others'),
      link: hub.link,
      position,
      halfSize: round(findDiamondHalfSize(pitch)),
      diamondPath: diamondPath(position, findDiamondHalfSize(pitch)),
      labelLeftPercent: round((position.x / CONNECTIONS_STAGE_WIDTH) * 100),
      labelTopPercent: round(((position.y - radius - LABEL_GAP) / stageHeight) * 100),
      stageLabel: `${hub.stageWord} · ${formatCount(otherCount)}`,
    };
  });

  const spokePath = viewHubs.map((hub) => linePath(center, hub.position)).join('');
  const crossTiePath = names
    .flatMap((name) =>
      name.hubIds.slice(1).map((hubId) => {
        const hubPosition = positionByHub.get(hubId);
        return hubPosition === undefined ? '' : linePath(name.position, hubPosition);
      }),
    )
    .join('');
  const connectedCount = connectedIds.size;
  return {
    title: `Connected to ${plural(connectedCount, 'other name', 'other names')}`,
    stageWidth: CONNECTIONS_STAGE_WIDTH,
    stageHeight,
    center: { ...center, radius: CENTER_RADIUS, riskLevel: candidate.risk_level },
    hubs: viewHubs,
    names,
    spokePath,
    crossTiePath,
    limitText:
      connectedCount > others.length
        ? `Showing the ${formatCount(others.length)} highest scores of ${formatCount(connectedCount)}`
        : null,
    levelSummary: describeLevels(names),
  };
}
