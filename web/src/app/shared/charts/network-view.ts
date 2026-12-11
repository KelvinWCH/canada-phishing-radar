import type { MatchKind, SignalKind } from '../models/site-data.models';
import { isCandidateId } from '../formats/candidate-id';
import { defang } from '../formats/defang';
import { formatCount } from '../formats/number-format';
import { formatTimeAgo } from '../formats/time-format';
import { findViewMiddle } from './graph-camera';
import { brandHubId } from './network-model';
import type {
  GraphCamera,
  LayoutFit,
  StagePoint,
  StageSize,
  ViewInset,
} from '../models/graph-camera.models';
import type { NetworkModel, NetworkNode, NetworkScope } from '../models/network-model.models';
import type {
  NetworkIndex,
  LitSet,
  NetworkReadout,
  MemberSummary,
  SignalSummary,
  DrawnNode,
  NewestRow,
  BrandIndexRow,
  WorldTransform,
  HubLabelInput,
  PlacedHubLabel,
  FlowLink,
  SignalValuePart,
} from '../models/network-view.models';
import { NO_INSET } from '../constants/graph-camera.constants';
import {
  HUB_BADGE_MAX_PX,
  HUB_BADGE_MIN_PX,
  HUB_BADGE_SCALE,
  MAP_EDGE_PX,
  MAP_GUIDE_HEIGHT_PX,
  MAP_PANEL_WIDTH_PX,
  MAP_SHEET_CLOSED_HEIGHT_PX,
  MAP_SHEET_GUIDE_HEIGHT_PX,
  MAP_SHEET_MAX_WIDTH_PX,
  MAP_TOOLBAR_HEIGHT_PX,
  MAX_FLOW_LINKS,
  MIN_MONOGRAM_FONT_PX,
  POINTER_SLACK_PX,
  TIE_PANEL_WIDE_STAGE_MIN_PX,
  TIE_PANEL_WIDE_WIDTH_PX,
  TIE_PANEL_WIDTH_PX,
  WHEEL_LINE_PX,
} from '../constants/network-view.constants';
import { MATCH_KIND_LABELS } from '../constants/contract-labels.constants';

const TOP_SIGNAL_COUNT = 3;
const MEMBER_LIST_LENGTH = 6;

export function buildNetworkIndex(model: NetworkModel): NetworkIndex {
  const neighbourIdsById = new Map<string, string[]>();
  const connect = (from: string, to: string): void => {
    const list = neighbourIdsById.get(from);
    if (list === undefined) {
      neighbourIdsById.set(from, [to]);
    } else {
      list.push(to);
    }
  };
  for (const link of model.links) {
    connect(link.candidateId, link.targetId);
    connect(link.targetId, link.candidateId);
  }
  return { nodeById: new Map(model.nodes.map((node) => [node.id, node])), neighbourIdsById };
}

/** The nodes a focus lights. */
export function findLitSet(index: NetworkIndex, focusId: string): LitSet | null {
  const focus = index.nodeById.get(focusId);
  if (focus === undefined) {
    return null;
  }
  const nodeIds = new Set<string>([focusId]);
  const linkKeys = new Set<string>();
  const neighbours = index.neighbourIdsById.get(focusId) ?? [];
  const light = (candidateId: string, targetId: string): void => {
    nodeIds.add(candidateId);
    nodeIds.add(targetId);
    linkKeys.add(`${candidateId}|${targetId}`);
  };
  if (focus.kind === 'candidate' || focus.kind === 'sighting') {
    for (const neighbourId of neighbours) {
      light(focusId, neighbourId);
      if (index.nodeById.get(neighbourId)?.kind === 'signal') {
        for (const memberId of index.neighbourIdsById.get(neighbourId) ?? []) {
          light(memberId, neighbourId);
        }
      }
    }
  } else {
    for (const candidateId of neighbours) {
      light(candidateId, focusId);
      if (focus.kind === 'signal') {
        for (const hubId of index.neighbourIdsById.get(candidateId) ?? []) {
          if (index.nodeById.get(hubId)?.kind === 'brand') {
            light(candidateId, hubId);
          }
        }
      }
    }
  }
  return { focusId, nodeIds, linkKeys };
}

/** What the readout says about the focused node, or about the whole network with no focus. */
export function buildNetworkReadout(
  model: NetworkModel,
  index: NetworkIndex,
  focusId: string | null,
): NetworkReadout {
  const focus = focusId === null ? undefined : index.nodeById.get(focusId);
  if (focus === undefined) {
    return {
      kind: 'summary',
      candidateCount: model.candidateCount,
      brandCount: model.brandCount,
      campaignCount: model.campaignCount,
      signalCount: model.signalCount,
      omittedCount: model.omittedCount,
      topSignals: model.nodes
        .filter((node) => node.kind === 'signal')
        .slice(0, TOP_SIGNAL_COUNT)
        .map(toSignalSummary),
    };
  }
  const neighbours = (index.neighbourIdsById.get(focus.id) ?? []).flatMap(
    (id) => index.nodeById.get(id) ?? [],
  );
  switch (focus.kind) {
    case 'candidate': {
      const signals = neighbours.filter((node) => node.kind === 'signal');
      const hub = neighbours.find((node) => node.kind === 'brand');
      const linkedIds = new Set(
        signals.flatMap((signal) => index.neighbourIdsById.get(signal.id) ?? []),
      );
      linkedIds.delete(focus.id);
      const linked = [...linkedIds].flatMap((id) => index.nodeById.get(id) ?? []);
      return {
        kind: 'candidate',
        id: focus.id,
        label: focus.label,
        riskLevel: focus.riskLevel,
        riskScore: focus.riskScore,
        brandId: focus.brandId,
        brandName: hub?.label ?? null,
        campaignId: focus.campaignId,
        revealAt: focus.revealAt,
        signals: signals.map(toSignalSummary),
        linkedCount: linkedIds.size,
        linked: toMemberSummaries(linked),
      };
    }
    case 'sighting': {
      const sighting = model.sightings.find((item) => item.id === focus.id);
      return {
        kind: 'sighting',
        id: focus.id,
        label: focus.label,
        brandId: focus.brandId,
        brandName: sighting?.brandName ?? null,
        matchKind: sighting?.matchKind ?? null,
        seenAt: focus.revealAt,
      };
    }
    case 'brand': {
      const candidates = neighbours.filter((node) => node.kind === 'candidate');
      return {
        kind: 'brand',
        id: focus.id,
        brandId: focus.brandId ?? '',
        label: focus.label,
        candidateCount: candidates.length,
        sightingCount: neighbours.length - candidates.length,
        highCount: candidates.filter((node) => node.riskLevel === 'high').length,
        linkedCount: candidates.filter((node) => node.campaignId !== null).length,
        members: toMemberSummaries(candidates),
      };
    }
    case 'signal':
      return {
        kind: 'signal',
        id: focus.id,
        label: focus.label,
        signalKind: focus.signalKind,
        memberCount: neighbours.length,
        members: toMemberSummaries(neighbours),
      };
  }
}

function toMemberSummaries(nodes: readonly NetworkNode[]): MemberSummary[] {
  return [...nodes]
    .sort((a, b) => (b.riskScore ?? 0) - (a.riskScore ?? 0) || a.id.localeCompare(b.id))
    .slice(0, MEMBER_LIST_LENGTH)
    .map((node) => ({
      id: node.id,
      label: node.label,
      riskLevel: node.riskLevel,
      riskScore: node.riskScore,
    }));
}

function toSignalSummary(node: NetworkNode): SignalSummary {
  return {
    id: node.id,
    label: node.label,
    signalKind: node.signalKind,
    memberCount: node.memberCount,
  };
}

/**
 * The node under the pointer: the nearest one whose drawn circle, widened by POINTER_SLACK_PX,
 * holds the point.
 */
export function findNodeAt(drawn: readonly DrawnNode[], point: StagePoint): string | null {
  let bestId: string | null = null;
  let bestDistance = Number.POSITIVE_INFINITY;
  for (const node of drawn) {
    const distance = Math.hypot(node.point.x - point.x, node.point.y - point.y);
    const reach = node.radius + POINTER_SLACK_PX;
    const weighted =
      node.kind !== 'brand'
        ? distance
        : distance <= node.radius
          ? -1
          : distance + POINTER_SLACK_PX / 2;
    if (distance <= reach && weighted < bestDistance) {
      bestDistance = weighted;
      bestId = node.id;
    }
  }
  return bestId;
}

/**
 * Candidates whose name holds every word of `query` (case and dots ignored, so `rbc login` finds
 * `login[.]rbc-example[.]test`), the highest scores first.
 */
export function searchNetwork(
  model: NetworkModel,
  query: string,
  limit: number,
): readonly NetworkNode[] {
  const words = normalizeForSearch(query)
    .split(' ')
    .filter((word) => word.length > 0);
  if (words.length === 0) {
    return [];
  }
  return model.nodes
    .filter(
      (node) =>
        node.kind !== 'signal' &&
        words.every((word) => normalizeForSearch(node.label).includes(word)),
    )
    .sort(
      (a, b) =>
        (a.kind === 'brand' ? 0 : 1) - (b.kind === 'brand' ? 0 : 1) ||
        (b.riskScore ?? 0) - (a.riskScore ?? 0),
    )
    .slice(0, limit);
}

function normalizeForSearch(text: string): string {
  return text
    .toLowerCase()
    .replaceAll('[.]', '.')
    .replace(/[^\p{L}\p{N}.-]+/gu, ' ')
    .trim();
}

/** The newest candidates, newest first: the arrivals feed. */
export function findNewestCandidates(model: NetworkModel, limit: number): readonly NetworkNode[] {
  return model.nodes
    .filter((node) => node.kind === 'candidate')
    .sort((a, b) => b.revealAt - a.revealAt || a.id.localeCompare(b.id))
    .slice(0, limit);
}

/**
 * The newest published names on the map, newest first, for the strip along its bottom: each with
 * its brand and how long before the data was published it was first seen.
 */
export function buildNewestRows(
  model: NetworkModel,
  reference: string,
  limit: number,
): readonly NewestRow[] {
  const brandNameById = new Map(
    model.nodes.flatMap((node) =>
      node.kind === 'brand' && node.brandId !== null ? [[node.brandId, node.label] as const] : [],
    ),
  );
  return findNewestCandidates(model, limit).map((node) => ({
    id: node.id,
    label: node.label,
    riskLevel: node.riskLevel,
    brandName: node.brandId === null ? null : (brandNameById.get(node.brandId) ?? null),
    seenAgo: formatTimeAgo(new Date(node.revealAt).toISOString(), reference),
  }));
}

/**
 * Every brand on the map, the most imitated first, each with its share of the biggest one's names.
 */
export function buildBrandIndex(model: NetworkModel): readonly BrandIndexRow[] {
  const hubs = model.nodes.filter((node) => node.kind === 'brand');
  const most = Math.max(1, ...hubs.map((hub) => hub.memberCount));
  return hubs
    .map((hub) => ({
      id: hub.id,
      brandId: hub.brandId ?? '',
      monogram: findBrandMonogram(hub.label),
      label: hub.label,
      count: hub.memberCount,
      share: hub.memberCount / most,
    }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label));
}

/** How wide the details panel is on a wide map with a stage this wide. */
export function findTiePanelWidth(stageWidth: number): number {
  return stageWidth >= TIE_PANEL_WIDE_STAGE_MIN_PX ? TIE_PANEL_WIDE_WIDTH_PX : TIE_PANEL_WIDTH_PX;
}

/**
 * What the map's docked furniture covers: on a wide stage the explorer on the left and the view
 * controls along the bottom, on a narrow one the closed sheet along the bottom.
 */
export function findMapInset(stage: StageSize): ViewInset {
  if (stage.width > MAP_SHEET_MAX_WIDTH_PX) {
    return {
      top: MAP_EDGE_PX + MAP_GUIDE_HEIGHT_PX,
      right: MAP_EDGE_PX,
      bottom: MAP_EDGE_PX + MAP_TOOLBAR_HEIGHT_PX,
      left: MAP_PANEL_WIDTH_PX + MAP_EDGE_PX,
    };
  }
  return {
    top: MAP_EDGE_PX,
    right: 0,
    bottom: MAP_SHEET_CLOSED_HEIGHT_PX + MAP_SHEET_GUIDE_HEIGHT_PX,
    left: 0,
  };
}

/**
 * A brand's monogram for its hub on the map: a leading all-capital word as it is (RBC, TD, KOHO),
 * otherwise the initials of a name of several words (National Bank → NB, Canada Revenue Agency →
 * CRA), otherwise the name's first letter (Scotiabank → S).
 */
export function findBrandMonogram(name: string): string {
  const words = name.split(/\s+/).filter((word) => word.length > 0);
  const first = words[0] ?? '';
  if (
    first.length >= 2 &&
    first.length <= 4 &&
    first === first.toUpperCase() &&
    /[A-Z]/.test(first)
  ) {
    return first;
  }
  if (words.length > 1) {
    return words
      .slice(0, 3)
      .map((word) => word.charAt(0).toUpperCase())
      .join('');
  }
  return first.charAt(0).toUpperCase();
}

/**
 * A monogram's font size in pixels: smaller for longer monograms, so each fits its badge; 0 when it
 * would be too small to read, and the badge is drawn plain.
 */
export function findMonogramFontSize(badgeDiameter: number, monogram: string): number {
  const share = monogram.length <= 2 ? 0.42 : monogram.length === 3 ? 0.33 : 0.27;
  const size = Math.round(badgeDiameter * share * 10) / 10;
  return size < MIN_MONOGRAM_FONT_PX ? 0 : size;
}

/**
 * A hub badge's diameter in pixels for a hub drawn with the given radius in pixels: never under
 * `minPx` nor over `maxPx` (HUB_BADGE_MIN_PX and HUB_BADGE_MAX_PX on a wide map, smaller on a
 * phone so the logos leave the dots around them visible).
 */
export function findHubBadgeDiameter(
  drawnRadius: number,
  minPx: number = HUB_BADGE_MIN_PX,
  maxPx: number = HUB_BADGE_MAX_PX,
): number {
  return Math.min(maxPx, Math.max(minPx, drawnRadius * HUB_BADGE_SCALE));
}

/** The map's query for a view of the network: the selected candidate to open on, by id only. */
export function buildMapQueryParams(selectedId: string | null): Readonly<Record<string, string>> {
  return isCandidateId(selectedId) ? { focus: selectedId } : {};
}

/**
 * The dot grid's spacing at a given drawing scale: it follows the zoom, folding back by halves so
 * the dots never crowd closer than `min` pixels or spread past twice that.
 */
export function findGridSpacing(scale: number, base: number, min: number): number {
  let spacing = base * scale;
  if (!(spacing > 0) || !Number.isFinite(spacing)) {
    return base;
  }
  while (spacing < min) {
    spacing *= 2;
  }
  while (spacing >= min * 2) {
    spacing /= 2;
  }
  return spacing;
}

/** Whether a wheel turn zooms. */
export function shouldWheelZoom(
  event: Pick<WheelEvent, 'ctrlKey' | 'metaKey'>,
  isWheelFree: boolean,
): boolean {
  return isWheelFree || event.ctrlKey || event.metaKey;
}

/**
 * How far a wheel turn over the map band's row of names scrolls it sideways, in pixels, since a
 * mouse wheel only turns up and down.
 */
export function findSidewaysScroll(
  event: Pick<WheelEvent, 'deltaX' | 'deltaY' | 'deltaMode' | 'ctrlKey'>,
  row: { readonly scrollLeft: number; readonly scrollWidth: number; readonly clientWidth: number },
): number | null {
  if (event.ctrlKey || Math.abs(event.deltaY) <= Math.abs(event.deltaX)) {
    return null;
  }
  const unit = event.deltaMode === 1 ? WHEEL_LINE_PX : event.deltaMode === 2 ? row.clientWidth : 1;
  const furthest = Math.max(0, row.scrollWidth - row.clientWidth);
  const target = Math.min(furthest, Math.max(0, row.scrollLeft + event.deltaY * unit));
  const distance = target - row.scrollLeft;
  return Math.abs(distance) < 1 ? null : distance;
}

/**
 * How the layout maps onto the stage before any zoom: its middle on the middle of the part of the
 * stage `inset` leaves free, filling that part.
 */
export function fitNetwork(
  circles: readonly { readonly x: number; readonly y: number; readonly radius: number }[],
  stage: { readonly width: number; readonly height: number },
  room: number,
  maxScale: number,
  inset: ViewInset = NO_INSET,
): { readonly scale: number; readonly from: StagePoint; readonly to: StagePoint } {
  const to = findViewMiddle(stage, inset);
  const viewWidth = stage.width - inset.left - inset.right;
  const viewHeight = stage.height - inset.top - inset.bottom;
  if (circles.length === 0 || !(viewWidth > 0) || !(viewHeight > 0)) {
    return { scale: 1, from: { x: 0, y: 0 }, to };
  }
  let minX = Number.POSITIVE_INFINITY;
  let maxX = Number.NEGATIVE_INFINITY;
  let minY = Number.POSITIVE_INFINITY;
  let maxY = Number.NEGATIVE_INFINITY;
  for (const circle of circles) {
    minX = Math.min(minX, circle.x - circle.radius);
    maxX = Math.max(maxX, circle.x + circle.radius);
    minY = Math.min(minY, circle.y - circle.radius);
    maxY = Math.max(maxY, circle.y + circle.radius);
  }
  const scale = Math.min(
    (viewWidth - 2 * room) / Math.max(maxX - minX, 1),
    (viewHeight - 2 * room) / Math.max(maxY - minY, 1),
    maxScale,
  );
  return {
    scale: Math.max(scale, 0.05),
    from: { x: (minX + maxX) / 2, y: (minY + maxY) / 2 },
    to,
  };
}

/** The one transform the whole drawing takes: the fit, then the reader's zoom and pan. */
export function findWorldTransform(
  fit: LayoutFit,
  camera: GraphCamera,
  stage: StageSize,
): WorldTransform {
  const scale = fit.scale * camera.zoom;
  const centreX = stage.width / 2;
  const centreY = stage.height / 2;
  return {
    scale,
    x: centreX + (fit.to.x - centreX) * camera.zoom + camera.panX - fit.from.x * scale,
    y: centreY + (fit.to.y - centreY) * camera.zoom + camera.panY - fit.from.y * scale,
  };
}

export function toStagePoint(point: StagePoint, transform: WorldTransform): StagePoint {
  return { x: point.x * transform.scale + transform.x, y: point.y * transform.scale + transform.y };
}

export function toLayoutPoint(point: StagePoint, transform: WorldTransform): StagePoint {
  return {
    x: (point.x - transform.x) / transform.scale,
    y: (point.y - transform.y) / transform.scale,
  };
}

const MIN_NODE_FIT = 0.8;
const MAX_NODE_FIT = 1.5;
const NODE_ZOOM_GROWTH = 0.5;

/**
 * The extra scale each node takes on top of the world's: a network fitted small (a big network on a
 * phone) keeps readable dots, and zooming in grows the dots with the root of the zoom only.
 */
export function findNodeScale(fitScale: number, zoom: number): number {
  if (!(fitScale > 0) || !(zoom > 0)) {
    return 1;
  }
  const comfortable = Math.min(MAX_NODE_FIT, Math.max(MIN_NODE_FIT, fitScale));
  return (comfortable / fitScale) * zoom ** (NODE_ZOOM_GROWTH - 1);
}

const LABEL_GAP_PX = 4;
const LABEL_HEIGHT_PX = 21;
const LABEL_CHARACTER_PX = 7;
const LABEL_PADDING_PX = 18;

/** About how wide a hub's label is on the stage, in pixels: its text and padding. */
export function estimateHubLabelWidth(text: string): number {
  return text.length * LABEL_CHARACTER_PX + LABEL_PADDING_PX;
}

/** Puts each hub's label under its hub, the busiest brand first. */
export function placeHubLabels(hubs: readonly HubLabelInput[], stage: StageSize): PlacedHubLabel[] {
  const placed: { left: number; top: number; right: number; bottom: number }[] = [];
  return hubs.map((hub) => {
    const width = estimateHubLabelWidth(hub.text);
    const box = {
      left: hub.point.x - width / 2,
      top: hub.point.y + hub.radius + LABEL_GAP_PX,
      right: hub.point.x + width / 2,
      bottom: hub.point.y + hub.radius + LABEL_GAP_PX + LABEL_HEIGHT_PX,
    };
    const isOutside =
      box.left < 0 || box.top < 0 || box.right > stage.width || box.bottom > stage.height;
    const isCrowded =
      isOutside ||
      placed.some(
        (other) =>
          box.left < other.right &&
          other.left < box.right &&
          box.top < other.bottom &&
          other.top < box.bottom,
      );
    if (!isCrowded) {
      placed.push(box);
    }
    return { id: hub.id, x: hub.point.x, y: box.top, isCrowded };
  });
}

/**
 * The ties dots flow along while a node is focused, outward from it: a name's dots run to the
 * signals it shares and on to the names that share them; a signal's to its names and on to their
 * brands; a brand's to its names, the highest scores first; a sighting's to its brand.
 */
export function findFlowLinks(
  index: NetworkIndex,
  focusId: string | null,
  positions: ReadonlyMap<string, StagePoint>,
  limit: number = MAX_FLOW_LINKS,
): FlowLink[] {
  const focus = focusId === null ? undefined : index.nodeById.get(focusId);
  if (focus === undefined) {
    return [];
  }
  const neighboursOf = (id: string): NetworkNode[] =>
    (index.neighbourIdsById.get(id) ?? []).flatMap((neighbourId) => {
      const node = index.nodeById.get(neighbourId);
      return node === undefined ? [] : [node];
    });
  const firstRing = findFirstFlowRing(focus, neighboursOf(focus.id));
  const secondRing = firstRing.flatMap((node) =>
    neighboursOf(node.id)
      .filter((next) =>
        focus.kind === 'candidate'
          ? node.kind === 'signal' && next.kind === 'candidate' && next.id !== focus.id
          : focus.kind === 'signal' && next.kind === 'brand',
      )
      .map((next) => ({ from: node.id, to: next.id, hop: 1 as const })),
  );
  const links: FlowLink[] = [];
  const keys = new Set<string>();
  const ties = [
    ...firstRing.map((node) => ({ from: focus.id, to: node.id, hop: 0 as const })),
    ...secondRing,
  ];
  for (const tie of ties) {
    const key = `${tie.from}>${tie.to}`;
    const from = positions.get(tie.from);
    const to = positions.get(tie.to);
    if (links.length >= limit || keys.has(key) || from === undefined || to === undefined) {
      continue;
    }
    keys.add(key);
    links.push({ key, from, to, hop: tie.hop });
  }
  return links;
}

function findFirstFlowRing(focus: NetworkNode, neighbours: readonly NetworkNode[]): NetworkNode[] {
  switch (focus.kind) {
    case 'candidate': {
      const signals = neighbours.filter((node) => node.kind === 'signal');
      return signals.length > 0 ? signals : neighbours.filter((node) => node.kind === 'brand');
    }
    case 'sighting':
      return neighbours.filter((node) => node.kind === 'brand');
    case 'signal':
      return neighbours.filter((node) => node.kind === 'candidate');
    case 'brand':
      return [...neighbours].sort(
        (a, b) => (b.riskScore ?? -1) - (a.riskScore ?? -1) || a.id.localeCompare(b.id),
      );
  }
}

const SIGNAL_VALUE_SEPARATOR = ' · ';
const ENDING_PATTERN = /^\.[a-z0-9-]+$/iu;
const NETWORK_PATTERN = /^AS\d+$/u;
const DAY_PATTERN = /^\d{4}-\d{2}-\d{2}$/u;

/**
 * A signal's value split into its labelled parts where its kind has them: a registrar pattern is
 * its registrar, brand (by name, when the network knows it), kind of lookalike and ending; a
 * network + day is the network and the registration day.
 */
export function splitSignalValue(
  kind: SignalKind | null,
  value: string,
  findBrandName: (brandId: string) => string | null,
): readonly SignalValuePart[] | null {
  const parts = value.split(SIGNAL_VALUE_SEPARATOR);
  if (kind === 'registrar_pattern') {
    const [registrar, brandId, matchKind, ending] = parts;
    if (
      parts.length !== 4 ||
      registrar === undefined ||
      brandId === undefined ||
      matchKind === undefined ||
      ending === undefined ||
      !ENDING_PATTERN.test(ending)
    ) {
      return null;
    }
    return [
      { label: 'Registrar', value: registrar },
      { label: 'Brand', value: findBrandName(brandId) ?? brandId },
      {
        label: 'Lookalike',
        value: isMatchKind(matchKind) ? MATCH_KIND_LABELS[matchKind] : matchKind,
      },
      { label: 'Ending', value: ending },
    ];
  }
  if (kind === 'asn_day') {
    const [network, day] = parts;
    if (
      parts.length !== 2 ||
      network === undefined ||
      day === undefined ||
      !NETWORK_PATTERN.test(network) ||
      !DAY_PATTERN.test(day)
    ) {
      return null;
    }
    return [
      { label: 'Network', value: network },
      { label: 'Registered', value: day },
    ];
  }
  return null;
}

/**
 * A signal's value as one line: its labelled parts joined where its kind has them (a registrar
 * pattern reads "registrar · Brand · Typo · .ca"), else the whole value defanged.
 */
export function formatSignalValue(
  kind: SignalKind | null,
  value: string,
  findBrandName: (brandId: string) => string | null,
): string {
  const parts = splitSignalValue(kind, value, findBrandName);
  return parts === null
    ? defang(value)
    : parts.map((part) => part.value).join(SIGNAL_VALUE_SEPARATOR);
}

/** Finds a brand's name in the network by its id: the label of its hub. */
export function findBrandNameIn(index: NetworkIndex): (brandId: string) => string | null {
  return (brandId) => index.nodeById.get(brandHubId(brandId))?.label ?? null;
}

function isMatchKind(value: string): value is MatchKind {
  return Object.hasOwn(MATCH_KIND_LABELS, value);
}

/** The SVG path of a diamond (a signal's mark) centred on a point. */
export function drawDiamond(point: StagePoint, radius: number): string {
  const x = roundToHundredth(point.x);
  const y = roundToHundredth(point.y);
  const r = roundToHundredth(radius * 1.25);
  return `M${x} ${y - r}L${x + r} ${y}L${x} ${y + r}L${x - r} ${y}Z`;
}

export function roundToHundredth(value: number): number {
  return Math.round(value * 100) / 100;
}

function countOf(count: number, noun: string): string {
  return `${formatCount(count)} ${noun}${count === 1 ? '' : 's'}`;
}

/** One or two sentences under the map's title: what is drawn, out of how much. */
export function describeMapSummary(network: NetworkModel, scope: NetworkScope): string {
  const drawn = network.candidateCount;
  const published = countOf(network.publishedCount, 'name');
  if (scope === 'signal') {
    return `${formatCount(drawn)} of ${published} show signs of phishing.`;
  }
  return network.omittedCount > 0
    ? `The top ${formatCount(drawn)} of ${published}, by score.`
    : `All ${countOf(drawn, 'name')}.`;
}
