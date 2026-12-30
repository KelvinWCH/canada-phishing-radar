import { describe, expect, it } from 'vitest';
import type { StageBox, StagePoint, StageSize } from '../models/graph-camera.models';
import type { TidiedNetwork } from '../models/network-tidy.models';
import { buildCandidateRecord } from '../testing/candidate-records';
import {
  HUB_LABEL_GAP_PX,
  HUB_LABEL_HEIGHT_PX,
  MAP_SHEET_TOOLBAR_HEIGHT_PX,
  MAP_SHEET_TOOLBAR_WIDTH_PX,
} from '../constants/network-view.constants';
import { NetworkLayout, findNodeRadius } from './network-graph/network-layout';
import { buildNetwork } from './network-model';
import { tidyNetwork } from './network-tidy';
import {
  estimateHubLabelWidth,
  findHubLabelText,
  findMapObstacles,
  findNodeScale,
  fitNetwork,
} from './network-view';

const ROOM = 30;
const MAX_SCALE = 2.2;
const BADGE_PX = 24;
const PHONE: StageSize = { width: 375, height: 589 };
const DESKTOP: StageSize = { width: 1056, height: 717 };

const candidates = Array.from({ length: 240 }, (_, index) => {
  const brand = index % 3 === 0 ? 0 : index % 14;
  return buildCandidateRecord({
    candidate_id: index.toString(16).padStart(12, '0'),
    display_domain_name: `name-${index.toString()}[.]example`,
    brand_id: `brand-${brand.toString()}`,
    brand_display_name: `Fictional Bank ${brand.toString()}`,
    risk_score: (index % 10) / 10,
  });
});
const network = buildNetwork({ graph: null, candidates, scope: 'all' });

function tidy(
  view: StageSize,
  obstacles: readonly StageBox[] = [],
  earlier: TidiedNetwork | null = null,
): TidiedNetwork {
  let positions: ReadonlyMap<string, StagePoint> | undefined = earlier?.positions;
  if (positions === undefined) {
    const layout = new NetworkLayout(network, { aspectRatio: view.width / view.height });
    layout.settle();
    positions = layout.readPositions();
  }
  return tidyNetwork(network, positions, {
    view,
    room: ROOM,
    maxScale: MAX_SCALE,
    badgeMinPx: BADGE_PX,
    badgeMaxPx: BADGE_PX,
    obstacles,
    frame: earlier?.frame ?? null,
  });
}

function draw(
  tidied: TidiedNetwork,
  view: StageSize,
): {
  readonly names: readonly StageBox[];
  readonly brands: readonly StageBox[];
  readonly dots: readonly StageBox[];
} {
  const fit = fitNetwork(tidied.frame, view, ROOM, MAX_SCALE);
  const scale = fit.scale * findNodeScale(fit.scale, 1, tidied.minNodeFit);
  const names: StageBox[] = [];
  const brands: StageBox[] = [];
  const dots: StageBox[] = [];
  for (const node of network.nodes) {
    const point = tidied.positions.get(node.id) ?? { x: Number.NaN, y: Number.NaN };
    const x = fit.to.x + (point.x - fit.from.x) * fit.scale;
    const y = fit.to.y + (point.y - fit.from.y) * fit.scale;
    const radius = node.kind === 'brand' ? BADGE_PX / 2 : findNodeRadius(node) * scale;
    const mark = { left: x - radius, top: y - radius, right: x + radius, bottom: y + radius };
    if (node.kind !== 'brand') {
      dots.push(mark);
      continue;
    }
    const halfWidth = estimateHubLabelWidth(findHubLabelText(node)) / 2;
    const top = mark.bottom + HUB_LABEL_GAP_PX;
    brands.push(mark);
    names.push({
      left: x - halfWidth,
      top,
      right: x + halfWidth,
      bottom: top + HUB_LABEL_HEIGHT_PX,
    });
  }
  return { names, brands, dots };
}

function isOver(first: StageBox, second: StageBox): boolean {
  return (
    first.left + 1 < second.right &&
    second.left + 1 < first.right &&
    first.top + 1 < second.bottom &&
    second.top + 1 < first.bottom
  );
}

describe('tidyNetwork', () => {
  it.each([
    ['a phone', PHONE],
    ['a desktop', DESKTOP],
  ])('keeps every brand name on %s clear of other names, brands and dots', (_, view) => {
    const { names, brands, dots } = draw(tidy(view), view);
    expect(names).toHaveLength(14);
    names.forEach((name, index) => {
      expect(names.filter((other, at) => at !== index && isOver(name, other))).toEqual([]);
      expect(brands.filter((brand) => isOver(name, brand))).toEqual([]);
      expect(dots.filter((dot) => isOver(name, dot))).toEqual([]);
      expect(name.left).toBeGreaterThanOrEqual(0);
      expect(name.right).toBeLessThanOrEqual(view.width);
      expect(name.bottom).toBeLessThanOrEqual(view.height);
    });
  });

  it('draws the dots smaller only where a small screen is full', () => {
    expect(tidy({ width: 360, height: 417 }).minNodeFit).toBeLessThan(0.8);
    expect(tidy(DESKTOP).minNodeFit).toBe(0.8);
  });

  it('fills the height of a phone', () => {
    const { names, brands } = draw(tidy(PHONE), PHONE);
    const top = Math.min(...brands.map((brand) => brand.top));
    const bottom = Math.max(...names.map((name) => name.bottom));
    expect(bottom - top).toBeGreaterThan(PHONE.height * 0.75);
  });

  it('keeps brands and names out from under the buttons on a phone', () => {
    const obstacles = findMapObstacles(PHONE);
    expect(obstacles).toContainEqual({
      left: PHONE.width - MAP_SHEET_TOOLBAR_WIDTH_PX,
      top: 0,
      right: PHONE.width,
      bottom: MAP_SHEET_TOOLBAR_HEIGHT_PX,
    });
    const { names, brands } = draw(tidy(PHONE, obstacles), PHONE);
    for (const obstacle of obstacles) {
      expect([...names, ...brands].filter((mark) => isOver(mark, obstacle))).toEqual([]);
    }
    expect(findMapObstacles(DESKTOP)).toEqual([]);
  });

  it('leaves a tidy map as it is when the same names come again', () => {
    const first = tidy(PHONE);
    const second = tidy(PHONE, [], first);
    const scale = fitNetwork(first.frame, PHONE, ROOM, MAX_SCALE).scale;
    for (const [id, point] of second.positions) {
      const before = first.positions.get(id) ?? { x: Number.NaN, y: Number.NaN };
      expect(Math.hypot(point.x - before.x, point.y - before.y) * scale).toBeLessThan(8);
    }
    expect(second.frame).toHaveLength(2);
  });

  it('gives an empty map no frame', () => {
    const empty = buildNetwork({ graph: null, candidates: [], scope: 'all' });
    expect(
      tidyNetwork(empty, new Map(), {
        view: PHONE,
        room: ROOM,
        maxScale: MAX_SCALE,
        badgeMinPx: BADGE_PX,
        badgeMaxPx: BADGE_PX,
        obstacles: [],
        frame: null,
      }),
    ).toEqual({ positions: new Map(), frame: [], minNodeFit: 0.8 });
  });
});
