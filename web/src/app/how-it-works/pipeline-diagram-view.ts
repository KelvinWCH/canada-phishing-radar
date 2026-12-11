import type {
  DiagramLayout,
  DiagramTip,
  DrawnNode,
  EdgePoints,
  LitEdge,
  NodePlacement,
  PipelineEdgeSpec,
  PipelineNodeId,
  PipelineNodeSpec,
  PipelineStepIndex,
} from './models/pipeline-diagram.models';
import {
  ARROW_LENGTH_PX,
  EDGE_CORNER_RADIUS_PX,
  PIPELINE_EDGES,
  PIPELINE_NODES,
  STEP_COUNT,
  STEP_TRAILS,
  TALL_LAYOUT,
  TIP_GAP_PX,
  TIP_WIDTH_PX,
  WIDE_LAYOUT,
  WIDE_LAYOUT_MIN_WIDTH_PX,
} from './constants/pipeline-diagram.constants';

function clamp(value: number, low: number, high: number): number {
  return Math.min(high, Math.max(low, value));
}

function round(value: number): number {
  return Math.round(value * 100) / 100;
}

/** The step index nearest to a number, held within the five steps. */
export function toStepIndex(index: number): PipelineStepIndex {
  return clamp(Math.round(index), 0, STEP_COUNT - 1) as PipelineStepIndex;
}

/**
 * An SVG path through the corners of a connector, each corner rounded by up to `radius`, never more
 * than half of either side of it, so short sides stay straight.
 */
export function roundElbowPath(points: EdgePoints, radius = EDGE_CORNER_RADIUS_PX): string {
  const [first, ...rest] = points;
  if (first === undefined) {
    return '';
  }
  const parts = [`M${round(first[0]).toString()} ${round(first[1]).toString()}`];
  rest.forEach((corner, offset) => {
    const before = points[offset] ?? corner;
    const after = rest[offset + 1];
    if (after === undefined) {
      parts.push(`L${round(corner[0]).toString()} ${round(corner[1]).toString()}`);
      return;
    }
    const inLength = Math.hypot(corner[0] - before[0], corner[1] - before[1]);
    const outLength = Math.hypot(after[0] - corner[0], after[1] - corner[1]);
    const cut = Math.min(radius, inLength / 2, outLength / 2);
    const toward = (from: readonly [number, number], length: number): string => {
      const share = length === 0 ? 0 : cut / length;
      const x = corner[0] + (from[0] - corner[0]) * share;
      const y = corner[1] + (from[1] - corner[1]) * share;
      return `${round(x).toString()} ${round(y).toString()}`;
    };
    parts.push(`L${toward(before, inLength)}`);
    parts.push(
      `Q${round(corner[0]).toString()} ${round(corner[1]).toString()} ${toward(after, outLength)}`,
    );
  });
  return parts.join(' ');
}

/**
 * The arrowhead at a connector's end: a triangle `length` long and as wide as it is long, its tip a
 * fifth of its length past the end, along the last side.
 */
export function arrowHeadPath(points: EdgePoints, length = ARROW_LENGTH_PX): string {
  const end = points.at(-1);
  const before = points.at(-2);
  if (end === undefined || before === undefined) {
    return '';
  }
  const sideLength = Math.hypot(end[0] - before[0], end[1] - before[1]);
  if (sideLength === 0) {
    return '';
  }
  const along = [(end[0] - before[0]) / sideLength, (end[1] - before[1]) / sideLength] as const;
  const across = [-along[1], along[0]] as const;
  const tip = [end[0] + along[0] * length * 0.2, end[1] + along[1] * length * 0.2] as const;
  const base = [tip[0] - along[0] * length, tip[1] - along[1] * length] as const;
  const half = length / 2;
  const point = (x: number, y: number): string => `${round(x).toString()} ${round(y).toString()}`;
  return (
    `M${point(tip[0], tip[1])} ` +
    `L${point(base[0] + across[0] * half, base[1] + across[1] * half)} ` +
    `L${point(base[0] - across[0] * half, base[1] - across[1] * half)} Z`
  );
}

/** The wide layout when there is room for it, else the tall one. */
export function chooseLayout(availableWidthPx: number): DiagramLayout {
  return availableWidthPx >= WIDE_LAYOUT_MIN_WIDTH_PX ? WIDE_LAYOUT : TALL_LAYOUT;
}

/** How much a layout shrinks to fit the room: never grown past its own size. */
export function fitScale(layout: DiagramLayout, availableWidthPx: number): number {
  if (availableWidthPx <= 0) {
    return 1;
  }
  return Math.min(1, availableWidthPx / layout.width);
}

/**
 * The connectors lit at a step: every connector of the steps before it, already on, and the step's
 * own, which fade in one after another.
 */
export function findLitEdges(step: PipelineStepIndex): readonly LitEdge[] {
  return STEP_TRAILS.slice(0, step + 1).flatMap((trails, index) =>
    trails.map((trail) =>
      index === step
        ? { ...trail, isNew: true }
        : { edgeId: trail.edgeId, delaySeconds: 0, isNew: false },
    ),
  );
}

/** "Step 3, Score". */
export function describeStepName(step: PipelineStepIndex, verbs: readonly string[]): string {
  return `Step ${(step + 1).toString()}, ${verbs[step] ?? ''}`;
}

function describeNode(
  spec: PipelineNodeSpec,
  caption: string | null,
  verbs: readonly string[],
): string {
  const shown = [spec.title, spec.subtitle, caption].filter((part) => part !== null).join(' ');
  return `${shown}, ${describeStepName(spec.step, verbs)}`;
}

/**
 * The boxes as drawn at a step: the step's own boxes are current, the earlier steps' are passed,
 * and the later steps' are ahead.
 */
export function drawNodes(input: {
  layout: DiagramLayout;
  step: PipelineStepIndex;
  captions: Readonly<Record<PipelineNodeId, string | null>>;
  verbs: readonly string[];
}): readonly DrawnNode[] {
  return PIPELINE_NODES.map((spec) => {
    const placement = input.layout.nodes[spec.id];
    const caption = input.captions[spec.id];
    const state =
      spec.step === input.step ? 'current' : spec.step < input.step ? 'passed' : 'ahead';
    return {
      ...spec,
      ...placement,
      state,
      caption,
      label: describeNode(spec, caption, input.verbs),
    };
  });
}

/**
 * How far down the tall layout to pan: a step's row that fits in the window sits in its middle, and
 * a taller one shows from its top.
 */
export function findTallPan(
  layout: DiagramLayout,
  step: PipelineStepIndex,
  windowHeight: number,
): number {
  const band = layout.bands[step];
  if (band === undefined) {
    return 0;
  }
  const top =
    band.size >= windowHeight ? band.start : band.start + band.size / 2 - windowHeight / 2;
  return clamp(top, 0, Math.max(0, layout.height - windowHeight));
}

/**
 * A box's details card: what the box does, its count, the boxes either side of it, its tools and
 * what a click does; and where the card goes, in the drawn pixels: under the box when the box sits
 * in the top half of what shows, else over it, centred on the box and kept inside the diagram.
 */
export function placeTip(input: {
  spec: PipelineNodeSpec;
  placement: NodePlacement;
  layout: DiagramLayout;
  scale: number;
  panY: number;
  windowHeight: number;
  verbs: readonly string[];
  caption: string | null;
  step: PipelineStepIndex;
}): DiagramTip {
  const { spec, placement, scale, panY } = input;
  const drawnWidth = input.layout.width * scale;
  const width = Math.min(TIP_WIDTH_PX, drawnWidth);
  const centreX = (placement.x + placement.width / 2) * scale;
  const top = (placement.y - panY) * scale;
  const bottom = (placement.y + placement.height - panY) * scale;
  const middle = (top + bottom) / 2;
  const isAbove = middle > (input.windowHeight * scale) / 2;
  const edges = Object.values(PIPELINE_EDGES);
  return {
    id: spec.id,
    title: spec.title,
    text: spec.tip,
    stepText: describeStepName(spec.step, input.verbs),
    captionText: input.caption,
    fromText: nameBoxes(edges.filter((edge) => edge.to === spec.id).map((edge) => edge.from)),
    toText: nameBoxes(edges.filter((edge) => edge.from === spec.id).map((edge) => edge.to)),
    tools: spec.tools,
    hintText: spec.step === input.step ? null : `Click to open step ${(spec.step + 1).toString()}`,
    x: round(clamp(centreX - width / 2, 0, drawnWidth - width)),
    y: round(isAbove ? top - TIP_GAP_PX : bottom + TIP_GAP_PX),
    isAbove,
  };
}

function nameBoxes(ids: readonly PipelineNodeId[]): string | null {
  const titles = PIPELINE_NODES.filter((node) => ids.includes(node.id)).map((node) => node.title);
  return titles.length === 0 ? null : titles.join(', ');
}

/** Whether a connector leaves or reaches a box. */
export function touchesNode(edge: PipelineEdgeSpec | undefined, id: PipelineNodeId): boolean {
  return edge !== undefined && (edge.from === id || edge.to === id);
}

/** A box and the boxes joined to it by one connector, either way. */
export function findNeighbourhood(id: PipelineNodeId): ReadonlySet<PipelineNodeId> {
  const ids = new Set<PipelineNodeId>([id]);
  for (const edge of Object.values(PIPELINE_EDGES)) {
    if (touchesNode(edge, id)) {
      ids.add(edge.from);
      ids.add(edge.to);
    }
  }
  return ids;
}

/** The steps a key moves to in the step tabs, or null for a key the tabs leave alone. */
export function findKeyedStep(key: string, step: PipelineStepIndex): PipelineStepIndex | null {
  switch (key) {
    case 'ArrowRight':
    case 'ArrowDown':
      return toStepIndex((step + 1) % STEP_COUNT);
    case 'ArrowLeft':
    case 'ArrowUp':
      return toStepIndex((step + STEP_COUNT - 1) % STEP_COUNT);
    case 'Home':
      return 0;
    case 'End':
      return toStepIndex(STEP_COUNT - 1);
    default:
      return null;
  }
}
