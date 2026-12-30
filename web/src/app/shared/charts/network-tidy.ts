import type { LayoutCircle, StageBox, StagePoint, StageSize } from '../models/graph-camera.models';
import type { NetworkModel } from '../models/network-model.models';
import type {
  NetworkTidyOptions,
  TidiedNetwork,
  TidyDot,
  TidyHub,
} from '../models/network-tidy.models';
import { findNodeRadius } from './network-graph/network-layout';
import {
  MIN_NODE_FIT,
  estimateHubLabelWidth,
  findHubBadgeDiameter,
  findHubLabelText,
  findNodeScale,
  fitNetwork,
} from './network-view';
import { HUB_LABEL_GAP_PX, HUB_LABEL_HEIGHT_PX } from '../constants/network-view.constants';

const TIDY_PASSES = 120;
const PULL_PASSES = 70;
const HUB_PULL = 0.004;
const DOT_PULL = 0.15;
const CLUSTER_PUSH = 0.45;
const CLUSTER_FILL = 0.45;
const MAX_STRETCH = 2;
const VIEW_MARGIN_PX = 8;
const HUB_GAP_PX = 6;
const DOT_GAP_PX = 1.5;
const LABEL_CLEARANCE_PX = 1;
const SIGNAL_REACH = 1.25;
const DOT_ROOM_SHARE = 0.3;
const SMALLEST_NODE_FIT = 0.5;

export function tidyNetwork(
  model: NetworkModel,
  positions: ReadonlyMap<string, StagePoint>,
  options: NetworkTidyOptions,
): TidiedNetwork {
  const { view, room, maxScale } = options;
  const circles = model.nodes.flatMap((node): LayoutCircle[] => {
    const point = positions.get(node.id);
    return point === undefined ? [] : [{ ...point, radius: findNodeRadius(node) }];
  });
  const fit = fitNetwork(options.frame ?? circles, view, room, maxScale);
  const minNodeFit = findMinNodeFit(model, options);
  const nodeScale = findNodeScale(fit.scale, 1, minNodeFit);
  const drawnScale = fit.scale * nodeScale;
  const isKept = options.frame !== null;
  const stretch = isKept ? { x: 1, y: 1 } : findStretch(circles, view, room, fit.scale);
  const hubs: TidyHub[] = [];
  const dots: TidyDot[] = [];
  const hubById = new Map<string, TidyHub>();
  for (const node of model.nodes) {
    const point = positions.get(node.id);
    if (point === undefined) {
      continue;
    }
    const x = fit.to.x + (point.x - fit.from.x) * fit.scale;
    const y = fit.to.y + (point.y - fit.from.y) * fit.scale;
    if (node.kind === 'brand') {
      const homeX = fit.to.x + (x - fit.to.x) * stretch.x;
      const homeY = fit.to.y + (y - fit.to.y) * stretch.y;
      const radius =
        findHubBadgeDiameter(
          findNodeRadius(node) * nodeScale * drawnScale,
          options.badgeMinPx,
          options.badgeMaxPx,
        ) / 2;
      const hub: TidyHub = {
        id: node.id,
        startX: x,
        startY: y,
        homeX,
        homeY,
        x: homeX,
        y: homeY,
        radius,
        halfWidth: Math.max(radius, estimateHubLabelWidth(findHubLabelText(node)) / 2),
        clusterArea: Math.PI * radius * radius,
      };
      hubs.push(hub);
      hubById.set(node.id, hub);
    } else {
      dots.push({
        id: node.id,
        startX: x,
        startY: y,
        x,
        y,
        radius: findNodeRadius(node) * drawnScale * (node.kind === 'signal' ? SIGNAL_REACH : 1),
        hubs: [],
      });
    }
  }
  tieDots(model, dots, hubById);
  for (const dot of dots) {
    const home = findDotHome(dot);
    dot.x = home.x;
    dot.y = home.y;
  }
  const reach = Math.max(1, ...dots.map((dot) => 2 * dot.radius + DOT_GAP_PX));
  for (let pass = 0; pass < TIDY_PASSES; pass += 1) {
    const pull = isKept ? 0 : Math.max(0, 1 - pass / PULL_PASSES);
    settleHubs(hubs, options, pull);
    for (const dot of dots) {
      const home = findDotHome(dot);
      dot.x += (home.x - dot.x) * DOT_PULL * pull;
      dot.y += (home.y - dot.y) * DOT_PULL * pull;
    }
    separateDots(dots, reach);
    for (const dot of dots) {
      for (const hub of hubs) {
        clearHub(dot, hub, view);
      }
      for (const obstacle of options.obstacles) {
        clearObstacle(dot, findDotBox(dot), obstacle);
      }
      dot.x = clamp(dot.x, dot.radius + VIEW_MARGIN_PX, view.width - dot.radius - VIEW_MARGIN_PX);
      dot.y = clamp(dot.y, dot.radius + VIEW_MARGIN_PX, view.height - dot.radius - VIEW_MARGIN_PX);
    }
  }
  const toLayout = (x: number, y: number): StagePoint => ({
    x: fit.from.x + (x - fit.to.x) / fit.scale,
    y: fit.from.y + (y - fit.to.y) / fit.scale,
  });
  return {
    positions: new Map([...hubs, ...dots].map((mark) => [mark.id, toLayout(mark.x, mark.y)])),
    frame:
      circles.length === 0
        ? []
        : [
            { ...toLayout(room, room), radius: 0 },
            { ...toLayout(view.width - room, view.height - room), radius: 0 },
          ],
    minNodeFit,
  };
}

function findMinNodeFit(model: NetworkModel, options: NetworkTidyOptions): number {
  const { view, obstacles, badgeMaxPx } = options;
  let room = view.width * view.height;
  for (const obstacle of obstacles) {
    room -= (obstacle.right - obstacle.left) * (obstacle.bottom - obstacle.top);
  }
  let dotArea = 0;
  for (const node of model.nodes) {
    if (node.kind === 'brand') {
      const width = Math.max(badgeMaxPx, estimateHubLabelWidth(findHubLabelText(node)));
      const height = badgeMaxPx + HUB_LABEL_GAP_PX + HUB_LABEL_HEIGHT_PX;
      room -= (width + HUB_GAP_PX) * (height + HUB_GAP_PX);
    } else {
      dotArea += Math.PI * (findNodeRadius(node) * MIN_NODE_FIT + DOT_GAP_PX / 2) ** 2;
    }
  }
  const share = Math.sqrt((Math.max(room, 0) * DOT_ROOM_SHARE) / Math.max(dotArea, 1));
  return clamp(MIN_NODE_FIT * share, SMALLEST_NODE_FIT, MIN_NODE_FIT);
}

function findStretch(
  circles: readonly LayoutCircle[],
  view: StageSize,
  room: number,
  scale: number,
): StagePoint {
  const width = findSpan(circles.map((circle) => circle.x)) * scale;
  const height = findSpan(circles.map((circle) => circle.y)) * scale;
  return {
    x: clamp((view.width - 2 * room) / Math.max(width, 1), 1, MAX_STRETCH),
    y: clamp((view.height - 2 * room) / Math.max(height, 1), 1, MAX_STRETCH),
  };
}

function findSpan(values: readonly number[]): number {
  return Math.max(...values) - Math.min(...values);
}

function tieDots(
  model: NetworkModel,
  dots: readonly TidyDot[],
  hubById: ReadonlyMap<string, TidyHub>,
): void {
  const dotById = new Map(dots.map((dot) => [dot.id, dot]));
  for (const link of model.links) {
    const hub = hubById.get(link.targetId);
    if (hub !== undefined) {
      dotById.get(link.candidateId)?.hubs.push(hub);
    }
  }
  for (const link of model.links) {
    const signal = dotById.get(link.targetId);
    if (signal !== undefined) {
      signal.hubs.push(...(dotById.get(link.candidateId)?.hubs ?? []));
    }
  }
  for (const dot of dots) {
    for (const hub of dot.hubs) {
      hub.clusterArea += (Math.PI * (dot.radius + DOT_GAP_PX) ** 2) / dot.hubs.length;
    }
  }
}

function findDotHome(dot: TidyDot): StagePoint {
  let x = 0;
  let y = 0;
  let total = 0;
  for (const hub of dot.hubs) {
    const weight = 1 / (1 + (hub.startX - dot.startX) ** 2 + (hub.startY - dot.startY) ** 2);
    x += (hub.x - hub.startX) * weight;
    y += (hub.y - hub.startY) * weight;
    total += weight;
  }
  return total === 0
    ? { x: dot.startX, y: dot.startY }
    : { x: dot.startX + x / total, y: dot.startY + y / total };
}

function settleHubs(hubs: readonly TidyHub[], options: NetworkTidyOptions, pull: number): void {
  const { view, obstacles } = options;
  for (const hub of hubs) {
    hub.x += (hub.homeX - hub.x) * HUB_PULL * pull;
    hub.y += (hub.homeY - hub.y) * HUB_PULL * pull;
  }
  hubs.forEach((first, index) => {
    for (const second of hubs.slice(index + 1)) {
      spreadClusters(first, second, pull);
      separateHubs(first, second);
    }
  });
  for (const hub of hubs) {
    for (const obstacle of obstacles) {
      clearObstacle(hub, findHubBox(hub), obstacle);
    }
    const side = hub.halfWidth + VIEW_MARGIN_PX;
    const top = hub.radius + VIEW_MARGIN_PX;
    const bottom = hub.radius + HUB_LABEL_GAP_PX + HUB_LABEL_HEIGHT_PX + VIEW_MARGIN_PX;
    hub.x = clamp(hub.x, side, view.width - side);
    hub.y = clamp(hub.y, top, view.height - bottom);
  }
}

function spreadClusters(first: TidyHub, second: TidyHub, pull: number): void {
  const wanted =
    Math.sqrt(first.clusterArea / CLUSTER_FILL / Math.PI) +
    Math.sqrt(second.clusterArea / CLUSTER_FILL / Math.PI);
  const dx = second.x - first.x;
  const dy = second.y - first.y || 1e-3;
  const distance = Math.hypot(dx, dy);
  if (distance >= wanted) {
    return;
  }
  const push = ((wanted - distance) / distance / 2) * CLUSTER_PUSH * pull;
  first.x -= dx * push;
  first.y -= dy * push;
  second.x += dx * push;
  second.y += dy * push;
}

function separateHubs(first: TidyHub, second: TidyHub): void {
  const upper = first.y <= second.y ? first : second;
  const lower = upper === first ? second : first;
  const down =
    upper.y +
    upper.radius +
    HUB_LABEL_GAP_PX +
    HUB_LABEL_HEIGHT_PX +
    HUB_GAP_PX -
    (lower.y - lower.radius);
  const across = first.halfWidth + second.halfWidth + HUB_GAP_PX - Math.abs(second.x - first.x);
  if (down <= 0 || across <= 0) {
    return;
  }
  if (down < across) {
    upper.y -= down / 2;
    lower.y += down / 2;
    return;
  }
  const side = first.x <= second.x ? 1 : -1;
  first.x -= (side * across) / 2;
  second.x += (side * across) / 2;
}

function separateDots(dots: readonly TidyDot[], reach: number): void {
  const columns = new Map<number, Map<number, TidyDot[]>>();
  for (const dot of dots) {
    const column = Math.floor(dot.x / reach);
    const row = Math.floor(dot.y / reach);
    for (let across = -1; across <= 1; across += 1) {
      for (let down = -1; down <= 1; down += 1) {
        for (const other of columns.get(column + across)?.get(row + down) ?? []) {
          pushApart(other, dot);
        }
      }
    }
    const rows = columns.get(column) ?? new Map<number, TidyDot[]>();
    columns.set(column, rows);
    const cell = rows.get(row);
    if (cell === undefined) {
      rows.set(row, [dot]);
    } else {
      cell.push(dot);
    }
  }
}

function pushApart(first: TidyDot, second: TidyDot): void {
  const dx = second.x - first.x;
  const dy = second.y - first.y || 1e-3;
  const distance = Math.hypot(dx, dy);
  const wanted = first.radius + second.radius + DOT_GAP_PX;
  if (distance >= wanted) {
    return;
  }
  const push = (wanted - distance) / distance / 2;
  first.x -= dx * push;
  first.y -= dy * push;
  second.x += dx * push;
  second.y += dy * push;
}

function clearHub(dot: TidyDot, hub: TidyHub, view: StageSize): void {
  const dx = dot.x - hub.x;
  const dy = dot.y - hub.y || 1e-3;
  const distance = Math.hypot(dx, dy);
  const wanted = hub.radius + dot.radius + DOT_GAP_PX;
  if (distance < wanted) {
    dot.x = hub.x + (dx / distance) * wanted;
    dot.y = hub.y + (dy / distance) * wanted;
  }
  const side = hub.halfWidth + dot.radius + LABEL_CLEARANCE_PX;
  const across = side - Math.abs(dot.x - hub.x);
  const labelTop = hub.y + hub.radius + HUB_LABEL_GAP_PX;
  const above = dot.y + dot.radius + LABEL_CLEARANCE_PX - labelTop;
  const below = labelTop + HUB_LABEL_HEIGHT_PX + LABEL_CLEARANCE_PX - (dot.y - dot.radius);
  if (across <= 0 || above <= 0 || below <= 0) {
    return;
  }
  const isBesideBadge = Math.abs(dot.x - hub.x) > hub.radius + dot.radius;
  const edge = dot.radius + VIEW_MARGIN_PX;
  const left = side - (hub.x - dot.x);
  const right = side - (dot.x - hub.x);
  const exits = [
    { x: 0, y: -above, isOpen: isBesideBadge && dot.y - above >= edge },
    { x: 0, y: below, isOpen: dot.y + below <= view.height - edge },
    { x: -left, y: 0, isOpen: dot.x - left >= edge },
    { x: right, y: 0, isOpen: dot.x + right <= view.width - edge },
  ].filter((exit) => exit.isOpen);
  const exit = exits.sort((a, b) => Math.hypot(a.x, a.y) - Math.hypot(b.x, b.y))[0];
  dot.x += exit?.x ?? 0;
  dot.y += exit?.y ?? 0;
}

function findHubBox(hub: TidyHub): StageBox {
  return {
    left: hub.x - hub.halfWidth,
    top: hub.y - hub.radius,
    right: hub.x + hub.halfWidth,
    bottom: hub.y + hub.radius + HUB_LABEL_GAP_PX + HUB_LABEL_HEIGHT_PX,
  };
}

function findDotBox(dot: TidyDot): StageBox {
  return {
    left: dot.x - dot.radius,
    top: dot.y - dot.radius,
    right: dot.x + dot.radius,
    bottom: dot.y + dot.radius,
  };
}

function clearObstacle(mark: TidyHub | TidyDot, box: StageBox, obstacle: StageBox): void {
  if (
    box.left >= obstacle.right ||
    box.right <= obstacle.left ||
    box.top >= obstacle.bottom ||
    box.bottom <= obstacle.top
  ) {
    return;
  }
  const across = obstacle.left <= 0 ? obstacle.right - box.left : obstacle.left - box.right;
  const down = obstacle.bottom - box.top;
  if (Math.abs(across) < down) {
    mark.x += across;
  } else {
    mark.y += down;
  }
}

function clamp(value: number, least: number, most: number): number {
  return Math.max(least, Math.min(most, value));
}
