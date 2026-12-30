import type { StagePoint } from '../../models/graph-camera.models';
import type { NetworkModel, NetworkNode } from '../../models/network-model.models';
import type {
  Body,
  Spring,
  NetworkLayoutOptions,
  CellKey,
} from '../../models/network-layout.models';
import {
  NETWORK_FEATURED_BRAND_ID,
  NETWORK_RESETTLE_TICKS,
  NETWORK_SETTLE_TICKS,
} from '../../constants/network-layout.constants';

const HUB_RADIUS = 6.5;
const HUB_RADIUS_PER_ROOT_MEMBER = 0.45;
const MAX_HUB_RADIUS = 10;
const CANDIDATE_MIN_RADIUS = 2.6;
const CANDIDATE_RADIUS_PER_SCORE = 2.8;
const UNSCORED_SHARE = 0.5;
const SIGNAL_RADIUS = 3.4;
const SIGHTING_RADIUS = 3.6;
const BUNDLE_RADIUS = 5.2;
const BUNDLE_RADIUS_PER_ROOT_MEMBER = 1.5;
const MAX_BUNDLE_RADIUS = 16;
const COLLISION_PADDING = 1.6;

const SPOKE_BASE_LENGTH = 24;
const SPOKE_LENGTH_PER_ROOT_MEMBER = 7;
const SPOKE_STRENGTH = 0.16;
const SIGNAL_LINK_LENGTH = 15;
const SIGNAL_LINK_STRENGTH = 0.28;

const REPULSION_CUTOFF = 80;
const REPULSION_STRENGTH = 26;
const HUB_REPULSION_STRENGTH = 160;
const HUB_GRAVITY = 0.03;
const NODE_GRAVITY = 0.0006;
const VELOCITY_KEPT = 0.58;
const MIN_ALPHA = 0.002;
const RESETTLE_ALPHA = 0.32;

const GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5));
const HUB_SPIRAL_STEP = 150;
const FEATURED_HUB_START: StagePoint = { x: 0, y: -0.6 * HUB_SPIRAL_STEP };

/** The radius a node is drawn at, in layout units, before any zoom. */
export function findNodeRadius(
  node: Pick<NetworkNode, 'kind' | 'riskScore' | 'memberCount'>,
): number {
  switch (node.kind) {
    case 'brand':
      return Math.min(
        MAX_HUB_RADIUS,
        HUB_RADIUS + Math.sqrt(node.memberCount) * HUB_RADIUS_PER_ROOT_MEMBER,
      );
    case 'signal':
      return SIGNAL_RADIUS;
    case 'candidate':
      return CANDIDATE_MIN_RADIUS + (node.riskScore ?? UNSCORED_SHARE) * CANDIDATE_RADIUS_PER_SCORE;
    case 'sighting':
      return SIGHTING_RADIUS;
    case 'bundle':
      return Math.min(
        MAX_BUNDLE_RADIUS,
        BUNDLE_RADIUS + Math.sqrt(node.memberCount) * BUNDLE_RADIUS_PER_ROOT_MEMBER,
      );
  }
}

export class NetworkLayout {
  private readonly bodies: Body[];
  private readonly hubs: Body[];
  private readonly springs: Spring[];
  private readonly bodyById: Map<string, Body>;
  private readonly alphaDecay: number;
  private readonly verticalGravityShare: number;
  private alpha: number;
  private mobileIds: ReadonlySet<string> | null = null;

  constructor(model: NetworkModel, options: NetworkLayoutOptions = {}) {
    const previous = options.previous ?? null;
    const isResettling = previous !== null && previous.size > 0;
    this.verticalGravityShare = Math.min(2.4, Math.max(0.6, options.aspectRatio ?? 1.6));
    this.bodies = placeBodies(model, isResettling ? previous : null);
    this.bodyById = new Map(this.bodies.map((body) => [body.id, body]));
    this.hubs = this.bodies.filter((body) => body.kind === 'brand');
    this.springs = buildSprings(model, this.bodyById);
    const ticks = isResettling ? NETWORK_RESETTLE_TICKS : NETWORK_SETTLE_TICKS;
    this.alpha = isResettling ? RESETTLE_ALPHA : 1;
    this.alphaDecay = 1 - (MIN_ALPHA / this.alpha) ** (1 / ticks);
  }

  settle(): void {
    while (this.alpha > MIN_ALPHA) {
      this.tick();
    }
  }

  step(tickCount: number): void {
    for (let index = 0; index < tickCount && this.alpha > MIN_ALPHA; index += 1) {
      this.tick();
    }
  }

  reheat(alpha: number): void {
    this.alpha = Math.max(this.alpha, alpha);
  }

  get isWarm(): boolean {
    return this.alpha > MIN_ALPHA;
  }

  hold(nodeId: string, point: StagePoint): void {
    const body = this.bodyById.get(nodeId);
    if (body === undefined) {
      return;
    }
    body.isHeld = true;
    body.x = point.x;
    body.y = point.y;
    body.vx = 0;
    body.vy = 0;
  }

  limitMotionTo(nodeIds: ReadonlySet<string> | null): void {
    this.mobileIds = nodeIds;
  }

  letGo(nodeId: string): void {
    const body = this.bodyById.get(nodeId);
    if (body !== undefined) {
      body.isHeld = false;
    }
  }

  moveTo(positions: ReadonlyMap<string, StagePoint>): void {
    for (const body of this.bodies) {
      const point = positions.get(body.id);
      if (point !== undefined) {
        body.x = point.x;
        body.y = point.y;
      }
    }
  }

  readPositions(): Map<string, StagePoint> {
    return new Map(this.bodies.map((body) => [body.id, { x: body.x, y: body.y }]));
  }

  private isStill(body: Body): boolean {
    return body.isHeld || (this.mobileIds !== null && !this.mobileIds.has(body.id));
  }

  private tick(): void {
    const alpha = this.alpha;
    this.pullSprings(alpha);
    this.repelNearby(alpha);
    this.repelHubs(alpha);
    for (const body of this.bodies) {
      if (this.isStill(body)) {
        body.vx = 0;
        body.vy = 0;
        continue;
      }
      const gravity = body.kind === 'brand' ? HUB_GRAVITY : NODE_GRAVITY;
      body.vx = (body.vx - body.x * gravity * alpha) * VELOCITY_KEPT;
      body.vy = (body.vy - body.y * gravity * this.verticalGravityShare * alpha) * VELOCITY_KEPT;
      body.x += body.vx;
      body.y += body.vy;
    }
    this.separateOverlaps();
    this.alpha *= 1 - this.alphaDecay;
  }

  private pullSprings(alpha: number): void {
    for (const spring of this.springs) {
      const { source, target } = spring;
      const dx = target.x + target.vx - source.x - source.vx || jitter(source.id);
      const dy = target.y + target.vy - source.y - source.vy || jitter(target.id);
      const distance = Math.hypot(dx, dy);
      const pull = ((distance - spring.length) / distance) * spring.strength * alpha;
      const total = source.mobility + target.mobility;
      if (!this.isStill(target)) {
        target.vx -= dx * pull * (target.mobility / total);
        target.vy -= dy * pull * (target.mobility / total);
      }
      if (!this.isStill(source)) {
        source.vx += dx * pull * (source.mobility / total);
        source.vy += dy * pull * (source.mobility / total);
      }
    }
  }

  private repelNearby(alpha: number): void {
    const cells = buildGrid(this.bodies, REPULSION_CUTOFF);
    forEachNearbyPair(this.bodies, cells, REPULSION_CUTOFF, (first, second, dx, dy, squared) => {
      const push = (REPULSION_STRENGTH * alpha) / squared;
      first.vx -= dx * push * first.mobility;
      first.vy -= dy * push * first.mobility;
      second.vx += dx * push * second.mobility;
      second.vy += dy * push * second.mobility;
    });
  }

  private repelHubs(alpha: number): void {
    for (let first = 0; first < this.hubs.length; first += 1) {
      for (let second = first + 1; second < this.hubs.length; second += 1) {
        const a = this.hubs[first];
        const b = this.hubs[second];
        if (a === undefined || b === undefined) {
          continue;
        }
        const dx = b.x - a.x || jitter(a.id);
        const dy = b.y - a.y || jitter(b.id);
        const push =
          (HUB_REPULSION_STRENGTH * a.charge * b.charge * alpha) / Math.max(dx * dx + dy * dy, 1);
        a.vx -= dx * push;
        a.vy -= dy * push;
        b.vx += dx * push;
        b.vy += dy * push;
      }
    }
  }

  private separateOverlaps(): void {
    const reach = 2 * (Math.max(MAX_HUB_RADIUS, MAX_BUNDLE_RADIUS) + COLLISION_PADDING);
    const cells = buildGrid(this.bodies, reach);
    forEachNearbyPair(this.bodies, cells, reach, (first, second, dx, dy, squared) => {
      const minimum = first.radius + second.radius + COLLISION_PADDING;
      if (squared >= minimum * minimum) {
        return;
      }
      const distance = Math.sqrt(squared);
      const overlap = (minimum - distance) / distance / 2;
      const isFirstStill = this.isStill(first);
      const isSecondStill = this.isStill(second);
      if (isFirstStill && isSecondStill) {
        return;
      }
      const firstShare = isFirstStill ? 0 : isSecondStill ? 2 : 1;
      const secondShare = isSecondStill ? 0 : isFirstStill ? 2 : 1;
      first.x -= dx * overlap * firstShare;
      first.y -= dy * overlap * firstShare;
      second.x += dx * overlap * secondShare;
      second.y += dy * overlap * secondShare;
    });
  }
}

/**
 * Where each hub starts: on a golden-angle spiral, the biggest in the middle. The featured brand
 * starts just above the middle instead, so the settled map shows it near the centre.
 */
export function placeHubSlots(hubs: readonly Pick<NetworkNode, 'id'>[]): StagePoint[] {
  return hubs.map((hub, index): StagePoint => {
    if (hub.id === `brand:${NETWORK_FEATURED_BRAND_ID}`) {
      return FEATURED_HUB_START;
    }
    const radius = HUB_SPIRAL_STEP * Math.sqrt(index);
    return {
      x: radius * Math.cos(index * GOLDEN_ANGLE),
      y: radius * Math.sin(index * GOLDEN_ANGLE),
    };
  });
}

function placeBodies(
  model: NetworkModel,
  previous: ReadonlyMap<string, StagePoint> | null,
): Body[] {
  const startById = new Map<string, StagePoint>();
  const hubs = model.nodes.filter((node) => node.kind === 'brand');
  const slots = placeHubSlots(hubs);
  hubs.forEach((hub, index) => {
    startById.set(hub.id, previous?.get(hub.id) ?? slots[index] ?? { x: 0, y: 0 });
  });
  const campaignAnchors = new Map<string, StagePoint>();
  const spokeCountByHubId = countSpokes(model);
  const candidates = model.nodes.filter(
    (node) => node.kind === 'candidate' || node.kind === 'sighting' || node.kind === 'bundle',
  );
  for (const candidate of candidates) {
    const known = previous?.get(candidate.id);
    if (known !== undefined) {
      startById.set(candidate.id, known);
      continue;
    }
    const hubId = candidate.brandId === null ? null : `brand:${candidate.brandId}`;
    const anchor =
      (hubId === null ? undefined : startById.get(hubId)) ??
      findCampaignAnchor(candidate.campaignId, campaignAnchors);
    const spokeLength = findSpokeLength(hubId === null ? 1 : (spokeCountByHubId.get(hubId) ?? 1));
    const angle = unitHash(candidate.id, 1) * 2 * Math.PI;
    const distance = spokeLength * (0.55 + 0.45 * unitHash(candidate.id, 2));
    startById.set(candidate.id, {
      x: anchor.x + distance * Math.cos(angle),
      y: anchor.y + distance * Math.sin(angle),
    });
  }
  for (const signal of model.nodes.filter((node) => node.kind === 'signal')) {
    const memberPoints = model.links
      .filter((link) => link.targetId === signal.id)
      .flatMap((link) => startById.get(link.candidateId) ?? []);
    const centre = averagePoint(memberPoints);
    startById.set(
      signal.id,
      previous?.get(signal.id) ?? {
        x: centre.x + (unitHash(signal.id, 3) - 0.5) * 6,
        y: centre.y + (unitHash(signal.id, 4) - 0.5) * 6,
      },
    );
  }
  return model.nodes.map((node, index) => {
    const start = startById.get(node.id) ?? { x: 0, y: 0 };
    return {
      index,
      id: node.id,
      kind: node.kind,
      radius: findNodeRadius(node),
      charge: Math.sqrt((spokeCountByHubId.get(node.id) ?? node.memberCount) + 1),
      mobility: node.kind === 'brand' ? 0.35 : 1,
      x: start.x,
      y: start.y,
      vx: 0,
      vy: 0,
      isHeld: false,
    };
  });
}

function buildSprings(model: NetworkModel, bodyById: ReadonlyMap<string, Body>): Spring[] {
  const spokeCountByHubId = countSpokes(model);
  return model.links.flatMap((link) => {
    const source = bodyById.get(link.candidateId);
    const target = bodyById.get(link.targetId);
    if (source === undefined || target === undefined) {
      return [];
    }
    return [
      link.kind === 'brand'
        ? {
            source,
            target,
            length: findSpokeLength(spokeCountByHubId.get(link.targetId) ?? 1),
            strength: SPOKE_STRENGTH,
          }
        : { source, target, length: SIGNAL_LINK_LENGTH, strength: SIGNAL_LINK_STRENGTH },
    ];
  });
}

function countSpokes(model: NetworkModel): Map<string, number> {
  const counts = new Map<string, number>();
  for (const link of model.links) {
    if (link.kind === 'brand') {
      counts.set(link.targetId, (counts.get(link.targetId) ?? 0) + 1);
    }
  }
  return counts;
}

function findSpokeLength(memberCount: number): number {
  return SPOKE_BASE_LENGTH + Math.sqrt(memberCount) * SPOKE_LENGTH_PER_ROOT_MEMBER;
}

function findCampaignAnchor(
  campaignId: string | null,
  anchors: Map<string, StagePoint>,
): StagePoint {
  const key = campaignId ?? '';
  const known = anchors.get(key);
  if (known !== undefined) {
    return known;
  }
  const index = anchors.size;
  const radius = HUB_SPIRAL_STEP * 0.8 * Math.sqrt(index);
  const anchor = {
    x: radius * Math.cos(index * GOLDEN_ANGLE),
    y: radius * Math.sin(index * GOLDEN_ANGLE),
  };
  anchors.set(key, anchor);
  return anchor;
}

function averagePoint(points: readonly StagePoint[]): StagePoint {
  if (points.length === 0) {
    return { x: 0, y: 0 };
  }
  return {
    x: points.reduce((sum, point) => sum + point.x, 0) / points.length,
    y: points.reduce((sum, point) => sum + point.y, 0) / points.length,
  };
}

function cellKey(column: number, row: number): CellKey {
  return column * 92_821 + row;
}

function buildGrid(bodies: readonly Body[], cellSize: number): Map<CellKey, Body[]> {
  const cells = new Map<CellKey, Body[]>();
  for (const body of bodies) {
    const key = cellKey(Math.floor(body.x / cellSize), Math.floor(body.y / cellSize));
    const cell = cells.get(key);
    if (cell === undefined) {
      cells.set(key, [body]);
    } else {
      cell.push(body);
    }
  }
  return cells;
}

function forEachNearbyPair(
  bodies: readonly Body[],
  cells: ReadonlyMap<CellKey, Body[]>,
  reach: number,
  visit: (first: Body, second: Body, dx: number, dy: number, squared: number) => void,
): void {
  const reachSquared = reach * reach;
  for (const first of bodies) {
    const column = Math.floor(first.x / reach);
    const row = Math.floor(first.y / reach);
    for (let columnOffset = -1; columnOffset <= 1; columnOffset += 1) {
      for (let rowOffset = -1; rowOffset <= 1; rowOffset += 1) {
        for (const second of cells.get(cellKey(column + columnOffset, row + rowOffset)) ?? []) {
          if (second.index <= first.index) {
            continue;
          }
          const dx = second.x - first.x || jitter(first.id);
          const dy = second.y - first.y || jitter(second.id);
          const squared = dx * dx + dy * dy;
          if (squared < reachSquared) {
            visit(first, second, dx, dy, squared);
          }
        }
      }
    }
  }
}

function jitter(id: string): number {
  return (unitHash(id, 9) - 0.5) * 1e-3;
}

/** A number in [0, 1) from an id and a salt (FNV-1a), the same on every run. */
export function unitHash(id: string, salt: number): number {
  let hash = 2_166_136_261 ^ salt;
  for (let index = 0; index < id.length; index += 1) {
    hash ^= id.charCodeAt(index);
    hash = Math.imul(hash, 16_777_619);
  }
  return (hash >>> 0) / 4_294_967_296;
}
