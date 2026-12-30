import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  ElementRef,
  Injector,
  afterNextRender,
  computed,
  effect,
  inject,
  input,
  linkedSignal,
  model,
  output,
  signal,
  untracked,
  viewChild,
} from '@angular/core';
import { NgTemplateOutlet } from '@angular/common';
import { RouterLink } from '@angular/router';
import type { CandidateRecord, GraphFile, SignalKind } from '../../models/site-data.models';
import { BrandLogo } from '../../components/brand-logo/brand-logo';
import { RiskBadge } from '../../components/risk-badge/risk-badge';
import { RollingNumber } from '../../components/rolling-number/rolling-number';
import { SuspectedText } from '../../components/suspected-text/suspected-text';
import { formatCount, formatScore } from '../../formats/number-format';
import { formatDateTime, formatTimeAgo } from '../../formats/time-format';
import { easeOutCubic, findFlickVelocity, growScale, slowGlide } from './graph-motion';
import { InView } from '../../motion/in-view';
import { MotionPreference } from '../../motion/motion-preference.service';
import { splitAroundNumber } from '../../motion/rolling-digits';
import { Clock } from '../../services/clock.service';
import { LiveUpdates } from '../../services/live-updates.service';
import {
  blendCameras,
  centreCamera,
  findContentBox,
  findViewMiddle,
  frameCircles,
  isRestingCamera,
  panCamera,
  zoomCamera,
} from '../graph-camera';
import { MapExplorer } from '../map-explorer/map-explorer';
import { NetworkLayout, findNodeRadius, unitHash } from './network-layout';
import { NetworkPanel } from '../network-panel/network-panel';
import { NetworkScene } from '../network-scene/network-scene';
import { tidyNetwork } from '../network-tidy';
import { buildTieTable, isInTieTable } from '../tie-table';
import { TiePanel } from '../tie-panel/tie-panel';
import {
  countRevealedMembers,
  findDrawnId,
  findOpenLitSet,
  foldNetwork,
  planFolds,
  seedPositions,
} from '../network-folding';
import { brandHubId, buildNetwork, findArrivals, findSightingArrivals } from '../network-model';
import {
  countRevealedCandidates,
  findCandidateTimes,
  findPacedGrowth,
  findPacedRevealTime,
  findRecentIds,
  findReplayGrowth,
  findReplayTime,
  isRevealed,
} from './network-reveal';
import {
  describeMapSummary,
  buildMapQueryParams,
  buildNetworkIndex,
  buildNetworkReadout,
  drawDiamond,
  findBrandMonogram,
  findBrandNameIn,
  findFlowLinks,
  findGridSpacing,
  MIN_NODE_FIT,
  findHubBadgeDiameter,
  findHubLabelText,
  findLitSet,
  findMapInset,
  findMapObstacles,
  findMonogramFontSize,
  findTiePanelWidth,
  estimateHubLabelWidth,
  findNodeAt,
  findNodeScale,
  findWorldTransform,
  fitNetwork,
  formatSignalValue,
  placeHubLabels,
  roundToHundredth,
  shouldWheelZoom,
  toLayoutPoint,
  toStagePoint,
} from '../network-view';
import type {
  CameraBounds,
  GraphCamera,
  LayoutCircle,
  StagePoint,
  StageSize,
  ViewInset,
} from '../../models/graph-camera.models';
import type {
  NetworkLink,
  NetworkLiveStatus,
  NetworkModel,
  NetworkNode,
  NetworkScope,
  NetworkSighting,
} from '../../models/network-model.models';
import type { DrawnNode, NetworkIndex } from '../../models/network-view.models';
import type { TieTable } from '../../models/tie-table.models';
import { waitForImages } from '../../motion/wait-for-images';
import type { PanVelocity, PointerSample } from '../../models/graph-motion.models';
import type {
  NetworkVariant,
  RevealState,
  Glide,
  CameraEase,
  PointerGesture,
  PinchGesture,
  HubLabel,
  FocusChip,
  ArrivalCallout,
  PulseRing,
  NodeState,
} from '../../models/network-graph.models';
import type { SceneFlow, SceneNode } from '../../models/network-scene.models';
import { NO_INSET, RESTING_CAMERA } from '../../constants/graph-camera.constants';
import {
  HUB_BADGE_MIN_PX,
  HUB_BADGE_MAX_PX,
  HUB_BADGE_MAX_SHEET_PX,
  HUB_BADGE_MIN_SHEET_PX,
  MAP_EDGE_PX,
  MAP_SHEET_MAX_WIDTH_PX,
  WHEEL_LINE_PX,
} from '../../constants/network-view.constants';
import { SIGNAL_KIND_ICONS } from '../../constants/contract-labels.constants';
import {
  CAMERA_EASE_FRAMES,
  DRAG_TICKS_PER_FRAME,
  FLICK_SAMPLE_MILLISECONDS,
} from '../../constants/graph-motion.constants';
import { SCRUBBER_STEPS } from '../../constants/network-graph.constants';
import {
  LOGO_WAIT_MILLISECONDS,
  REPLAY_FRAMES,
  REVEAL_FRAMES,
} from '../../constants/network-reveal.constants';

const ZOOM_STEP = 1.6;
const DOUBLE_CLICK_ZOOM = 2;
const NETWORK_MAX_ZOOM = 8;
const MAP_MIN_ZOOM = 0.6;
const FOCUS_ZOOM = 2.4;
const FRAME_MAX_ZOOM = 3;
const FRAME_ROOM_PX = 40;
const WHEEL_ZOOM_RATE = 0.0025;
const DRAG_THRESHOLD_PX = 4;
const PAN_STEP_PX = 64;
const EDGE_ROOM_PX = 30;
const MAX_FIT_SCALE = 2.2;
const GRID_BASE_UNITS = 24;
const GRID_MIN_PX = 16;
const GLIDE_FRAMES = 54;
const DRAG_REHEAT = 0.12;
const CHIP_FLIP_SHARE = 0.62;
const CHIP_GAP_PX = 8;
const GRID_BLEED_PX = GRID_MIN_PX * 2;
const FLOW_RADIUS_PX = 1.9;
const FLOW_HOP_DELAY_MILLISECONDS = 880;
const FLOW_STAGGER_MILLISECONDS = 180;
const WHEEL_HINT_MILLISECONDS = 1600;
const CALLOUT_MILLISECONDS = 6000;
const PULSE_PERIOD_MILLISECONDS = 3600;
const COUNT_SIZE_SHARE = 1.05;
const LONG_COUNT_SIZE_SHARE = 0.8;
const RELAYOUT_ASPECT_RATIO = 1.4;
const RELAYOUT_WIDTH_RATIO = 1.15;
const MAX_NEW_NODE_SHARE = 0.25;
const EMPTY_STAGE: StageSize = { width: 0, height: 0 };

let nextGraphNumber = 0;

function isSameSize(first: StageSize | null, second: StageSize | null): boolean {
  return first?.width === second?.width && first?.height === second?.height;
}

function roundToTenth(value: number): number {
  return Math.round(value * 10) / 10;
}

const REVEALED_KEY = 'phishing-radar.network-revealed';

function sessionStorageOf(element: HTMLElement): Storage | null {
  try {
    return element.ownerDocument.defaultView?.sessionStorage ?? null;
  } catch {
    return null;
  }
}

/** Whether the network already grew once in this tab: it only plays on the first visit. */
function hasRevealedThisSession(element: HTMLElement): boolean {
  try {
    return sessionStorageOf(element)?.getItem(REVEALED_KEY) === '1';
  } catch {
    return false;
  }
}

function markRevealedThisSession(element: HTMLElement): void {
  try {
    sessionStorageOf(element)?.setItem(REVEALED_KEY, '1');
  } catch {
    // Storage can be off; the network then grows on every visit.
  }
}

function isOnControl(target: EventTarget | null): boolean {
  return target instanceof Element && target.closest('button, a, input') !== null;
}

function findDistance(first: StagePoint, second: StagePoint): number {
  return Math.hypot(first.x - second.x, first.y - second.y);
}

function findMiddle(first: StagePoint, second: StagePoint): StagePoint {
  return { x: (first.x + second.x) / 2, y: (first.y + second.y) / 2 };
}

function isSameSceneNode(first: SceneNode, second: SceneNode): boolean {
  return (
    first.x === second.x &&
    first.y === second.y &&
    first.radius === second.radius &&
    first.kind === second.kind &&
    first.riskLevel === second.riskLevel &&
    first.signalKind === second.signalKind &&
    first.countText === second.countText
  );
}

function isLikeSize(size: StageSize, kept: StageSize): boolean {
  const aspectChange = size.width / size.height / (kept.width / kept.height);
  const widthChange = size.width / kept.width;
  return (
    Math.max(aspectChange, 1 / aspectChange) < RELAYOUT_ASPECT_RATIO &&
    Math.max(widthChange, 1 / widthChange) < RELAYOUT_WIDTH_RATIO
  );
}

function drawLink(
  link: NetworkLink,
  nodeById: ReadonlyMap<string, NetworkNode>,
  positions: ReadonlyMap<string, StagePoint>,
  revealTime: number,
): string | null {
  const from = nodeById.get(link.candidateId);
  const to = nodeById.get(link.targetId);
  const start = positions.get(link.candidateId);
  const end = positions.get(link.targetId);
  if (
    from === undefined ||
    to === undefined ||
    start === undefined ||
    end === undefined ||
    !isRevealed(from, revealTime) ||
    !isRevealed(to, revealTime)
  ) {
    return null;
  }
  return `M${roundToTenth(start.x).toString()} ${roundToTenth(start.y).toString()}L${roundToTenth(end.x).toString()} ${roundToTenth(end.y).toString()}`;
}

function blendPositions(
  from: ReadonlyMap<string, StagePoint>,
  to: ReadonlyMap<string, StagePoint>,
  share: number,
): Map<string, StagePoint> {
  const blended = new Map<string, StagePoint>();
  for (const [id, end] of to) {
    const start = from.get(id) ?? end;
    blended.set(id, {
      x: start.x + (end.x - start.x) * share,
      y: start.y + (end.y - start.y) * share,
    });
  }
  return blended;
}

/**
 * The campaign network, drawn whole: a hub for each brand, every candidate on a spoke from its
 * brand's hub (a disc colored by risk level, sized by score), and the shared signals (diamonds)
 * that tie candidates into campaigns, so a campaign shows as a knot of names between hubs.
 */
@Component({
  selector: 'app-network-graph',
  imports: [
    BrandLogo,
    MapExplorer,
    NetworkPanel,
    NetworkScene,
    NgTemplateOutlet,
    RiskBadge,
    RollingNumber,
    RouterLink,
    SuspectedText,
    TiePanel,
  ],
  host: { '[class.is-map]': 'isMap()', '(keydown)': 'onHostKeydown($event)' },
  hostDirectives: [InView],
  templateUrl: './network-graph.html',
  styleUrls: ['./network-graph.scss', './network-map.scss'],
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class NetworkGraph {
  readonly graph = input<GraphFile | null>(null);
  readonly candidates = input<readonly CandidateRecord[] | null>(null);
  readonly variant = input<NetworkVariant>('embedded');
  readonly scope = model<NetworkScope>('all');
  readonly height = input<number | null>(null);
  readonly heading = input('Campaign network');
  readonly framedId = input<string | null>(null);
  readonly previewId = input<string | null>(null);
  readonly selectedId = model<string | null>(null);
  readonly publishedAt = input<string | null>(null);
  readonly isLive = input(false);
  readonly sightings = input<readonly NetworkSighting[]>([]);
  readonly liveStatus = input<NetworkLiveStatus | null>(null);
  readonly emptyHint = input(
    'Hover or select a name, a brand or a shared signal to see what it is tied to.',
  );

  readonly opened = output();

  private readonly stage = viewChild<ElementRef<HTMLDivElement>>('stage');
  private readonly host = inject<ElementRef<HTMLElement>>(ElementRef);
  private readonly inView = inject(InView);
  private readonly motion = inject(MotionPreference);
  private readonly clock = inject(Clock);
  private readonly live = inject(LiveUpdates);
  protected readonly zoomStep = ZOOM_STEP;
  protected readonly scrubberSteps = SCRUBBER_STEPS;
  protected readonly formatCount = formatCount;
  protected readonly formatScore = formatScore;

  protected readonly isMap = computed(() => this.variant() === 'map');
  protected readonly rateParts = computed(() => {
    const rateText = this.liveStatus()?.rateText ?? null;
    return rateText === null ? null : splitAroundNumber(rateText);
  });
  protected readonly isPanelClosed = signal(false);
  protected readonly isFullscreen = signal(false);
  protected readonly canFullscreen = this.host.nativeElement.ownerDocument.fullscreenEnabled;
  protected readonly panelBodyId = `network-graph-${(nextGraphNumber++).toString()}-panel`;
  private readonly isWheelArmed = signal(false);
  protected readonly camera = signal<GraphCamera>(RESTING_CAMERA);
  private readonly isSliding = signal(false);
  private readonly drawnCamera = linkedSignal<
    { readonly camera: GraphCamera; readonly isSliding: boolean },
    GraphCamera
  >({
    source: () => ({ camera: this.camera(), isSliding: this.isSliding() }),
    computation: (source, previous) => {
      const kept = previous?.value;
      return source.isSliding && kept?.zoom === source.camera.zoom ? kept : source.camera;
    },
  });
  private readonly stageSize = signal<StageSize | null>(null, { equal: isSameSize });
  protected readonly hoveredId = signal<string | null>(null);
  protected readonly draggedId = signal<string | null>(null);
  protected readonly isPanning = signal(false);
  protected readonly revealState = signal<RevealState>('waiting');
  private readonly revealProgress = signal(0);
  private readonly areLogosReady = signal(false);
  protected readonly replayProgress = signal(0);
  protected readonly isWheelHintShown = signal(false);
  protected readonly isGuideClosed = linkedSignal<string | null, boolean>({
    source: () => this.selectedId(),
    computation: (selectedId, previous) => (previous?.value ?? false) || selectedId !== null,
  });
  protected readonly isGuideShown = computed(() => this.isMap() && !this.isGuideClosed());
  private readonly hubBadgeMinPx = computed(() =>
    this.isWideMap() ? HUB_BADGE_MIN_PX : HUB_BADGE_MIN_SHEET_PX,
  );
  private readonly hubBadgeMaxPx = computed(() =>
    this.isMap() && !this.isWideMap() ? HUB_BADGE_MAX_SHEET_PX : HUB_BADGE_MAX_PX,
  );
  private readonly positions = signal<ReadonlyMap<string, StagePoint>>(new Map());
  private readonly settledCircles = signal<readonly LayoutCircle[]>([]);
  private readonly minNodeFit = signal(MIN_NODE_FIT);
  protected readonly arrivalIds = signal<ReadonlySet<string>>(new Set());
  protected readonly calloutId = signal<string | null>(null);

  private drawnNodeById = new Map<string, SceneNode>();
  private layout: NetworkLayout | null = null;
  private laidOutModel: NetworkModel | null = null;
  private laidOutView: StageSize | null = null;
  private positionsBeforeOpening: ReadonlyMap<string, StagePoint> | null = null;
  private laidOutData: { graph: GraphFile | null; candidates: readonly CandidateRecord[] | null } =
    { graph: null, candidates: null };
  private calloutTimer: number | null = null;
  private isLayoutRunning = false;
  private glide: Glide | null = null;
  private cameraEase: CameraEase | null = null;
  private panGlide: PanVelocity | null = null;
  private panSamples: PointerSample[] = [];
  private gesture: PointerGesture | null = null;
  private pinch: PinchGesture | null = null;
  private readonly activePointers = new Map<number, StagePoint>();
  private frameHandle: number | null = null;
  private wheelHintTimer: number | null = null;
  private hasFramedNode = false;
  private awaitedFrameId: string | null = null;
  private openingFrame: { readonly nodeId: string; readonly camera: GraphCamera } | null = null;
  private hasToggledPanel = false;
  private isPanelSizedNarrow: boolean | null = null;

  private readonly viewInset = computed((): ViewInset => {
    const stage = this.stageSize();
    return this.isMap() && stage !== null ? findMapInset(stage) : NO_INSET;
  });

  private readonly viewSize = computed(
    (): StageSize | null => {
      const stage = this.stageSize();
      if (stage === null) {
        return null;
      }
      const inset = this.viewInset();
      return {
        width: stage.width - inset.left - inset.right,
        height: stage.height - inset.top - inset.bottom,
      };
    },
    { equal: isSameSize },
  );

  private readonly layoutView = linkedSignal<StageSize | null, StageSize | null>({
    source: this.viewSize,
    computation: (size, previous) => {
      const kept = previous?.value ?? null;
      if (size === null || !(size.width > 0) || !(size.height > 0)) {
        return kept;
      }
      return kept !== null && isLikeSize(size, kept) ? kept : size;
    },
  });

  protected readonly network = computed(() =>
    buildNetwork({
      graph: this.graph(),
      candidates: this.candidates(),
      scope: this.scope(),
      sightings: this.sightings(),
    }),
  );

  private readonly index = computed(() => buildNetworkIndex(this.network()));

  private readonly foldPlan = computed(() =>
    planFolds(this.network(), this.publishedAtMilliseconds()),
  );

  private readonly openBundleId = linkedSignal<string | null, string | null>({
    source: () => {
      const selectedId = this.selectedId();
      return selectedId === null
        ? null
        : (this.foldPlan().bundleIdByNodeId.get(selectedId) ?? null);
    },
    computation: (selectedBundleId, previous) => selectedBundleId ?? previous?.value ?? null,
  });

  private readonly drawnNetwork = computed(() =>
    foldNetwork(this.network(), this.foldPlan(), this.openBundleId()),
  );
  private readonly drawnIndex = computed(() => buildNetworkIndex(this.drawnNetwork()));
  protected readonly hasBundles = computed(() => this.foldPlan().bundleById.size > 0);
  private readonly candidateTimes = computed(() => findCandidateTimes(this.network()));

  private readonly publishedAtMilliseconds = computed(() => {
    const publishedAt = this.publishedAt();
    return publishedAt === null ? this.network().lastSeenAt : Date.parse(publishedAt);
  });

  private readonly recentIds = computed(() =>
    findRecentIds(this.network(), this.publishedAtMilliseconds()),
  );

  private readonly isLaidOut = computed(
    () =>
      this.positions().size > 0 ||
      (this.layoutView() !== null && this.network().nodes.length === 0),
  );

  private readonly areBrandsHeld = computed(
    () => this.revealState() === 'waiting' || this.revealState() === 'revealing',
  );

  protected readonly revealTime = computed((): number => {
    switch (this.revealState()) {
      case 'waiting':
        return Number.NEGATIVE_INFINITY;
      case 'revealing':
        return findPacedRevealTime(this.candidateTimes(), this.revealProgress());
      case 'replaying':
      case 'paused':
        return findReplayTime(this.network(), this.replayProgress());
      case 'done':
        return Number.POSITIVE_INFINITY;
    }
  });

  private readonly growth = computed((): ((node: NetworkNode) => number) => {
    switch (this.revealState()) {
      case 'revealing': {
        const times = this.candidateTimes();
        const progress = this.revealProgress();
        return (node) =>
          node.kind === 'brand' ? 1 : growScale(findPacedGrowth(times, node.revealAt, progress));
      }
      case 'replaying':
      case 'paused': {
        const network = this.network();
        const progress = this.replayProgress();
        return (node) => growScale(findReplayGrowth(network, node.revealAt, progress));
      }
      case 'waiting':
      case 'done':
        return () => 1;
    }
  });

  protected readonly sceneNodes = computed((): readonly SceneNode[] => {
    const positions = this.positions();
    const revealTime = this.revealTime();
    const nodeScale = this.drawnNodeScale();
    const growth = this.growth();
    const areBrandsHeld = this.areBrandsHeld();
    const previousById = this.drawnNodeById;
    const bundleById = this.foldPlan().bundleById;
    const nodes: SceneNode[] = [];
    for (const node of this.drawnNetwork().nodes) {
      const point = positions.get(node.id);
      const isHeld = areBrandsHeld && node.kind === 'brand';
      if (point === undefined || (!isHeld && !isRevealed(node, revealTime))) {
        continue;
      }
      const radius = findNodeRadius(node) * nodeScale * growth(node);
      const bundle = node.kind === 'bundle' ? bundleById.get(node.id) : undefined;
      const countText =
        bundle === undefined ? null : formatCount(countRevealedMembers(bundle, revealTime));
      const countShare = (countText?.length ?? 0) > 2 ? LONG_COUNT_SIZE_SHARE : COUNT_SIZE_SHARE;
      const drawn: SceneNode = {
        id: node.id,
        kind: node.kind,
        riskLevel: node.riskLevel,
        signalKind: node.signalKind,
        x: roundToHundredth(point.x),
        y: roundToHundredth(point.y),
        radius: roundToHundredth(radius),
        diamond: null,
        countText,
        countSize: roundToHundredth(radius * countShare),
      };
      const kept = previousById.get(node.id);
      nodes.push(
        kept !== undefined && isSameSceneNode(kept, drawn)
          ? kept
          : { ...drawn, diamond: node.kind === 'signal' ? drawDiamond(point, radius) : null },
      );
    }
    this.drawnNodeById = new Map(nodes.map((node) => [node.id, node]));
    return nodes;
  });

  protected readonly focusId = computed(
    () => this.draggedId() ?? this.hoveredId() ?? this.previewId() ?? this.selectedId(),
  );

  private readonly drawnFocusId = computed(() => {
    const focusId = this.focusId();
    return focusId === null ? null : findDrawnId(this.foldPlan(), this.openBundleId(), focusId);
  });

  protected readonly lit = computed(() => {
    const focusId = this.drawnFocusId();
    if (focusId !== null) {
      return findLitSet(this.drawnIndex(), focusId);
    }
    const openBundle = this.foldPlan().bundleById.get(this.openBundleId() ?? '');
    return openBundle === undefined || this.isReplayOpen()
      ? null
      : findOpenLitSet(this.drawnIndex(), openBundle);
  });

  protected readonly linkPaths = computed(() => {
    const positions = this.positions();
    const revealTime = this.revealTime();
    const nodeById = this.drawnIndex().nodeById;
    let spokes = '';
    let ties = '';
    for (const link of this.drawnNetwork().links) {
      const segment = drawLink(link, nodeById, positions, revealTime);
      if (segment === null) {
        continue;
      }
      if (link.kind === 'brand') {
        spokes += segment;
      } else {
        ties += segment;
      }
    }
    return { spokes, ties };
  });

  protected readonly litLinkPath = computed(() => {
    const lit = this.lit();
    if (lit === null) {
      return '';
    }
    const positions = this.positions();
    const revealTime = this.revealTime();
    const nodeById = this.drawnIndex().nodeById;
    let path = '';
    for (const link of this.drawnNetwork().links) {
      if (lit.linkKeys.has(link.key)) {
        path += drawLink(link, nodeById, positions, revealTime) ?? '';
      }
    }
    return path;
  });

  protected readonly litNodes = computed((): readonly SceneNode[] => {
    const lit = this.lit();
    return lit === null ? [] : this.sceneNodes().filter((node) => lit.nodeIds.has(node.id));
  });

  protected readonly flows = computed((): readonly SceneFlow[] => {
    if (this.motion.isReduced() || this.revealState() !== 'done' || this.draggedId() !== null) {
      return [];
    }
    return findFlowLinks(this.drawnIndex(), this.drawnFocusId(), this.positions()).map((link) => ({
      key: link.key,
      path:
        `M${roundToHundredth(link.from.x).toString()} ${roundToHundredth(link.from.y).toString()}` +
        `L${roundToHundredth(link.to.x).toString()} ${roundToHundredth(link.to.y).toString()}`,
      delayMilliseconds:
        link.hop * FLOW_HOP_DELAY_MILLISECONDS +
        Math.round(unitHash(link.key, 3) * FLOW_STAGGER_MILLISECONDS),
    }));
  });

  protected readonly flowWidth = computed(() =>
    roundToHundredth((FLOW_RADIUS_PX * 2) / Math.max(this.drawnTransform().scale, 1e-6)),
  );

  private readonly fit = computed(() =>
    fitNetwork(
      this.settledCircles(),
      this.stageSize() ?? EMPTY_STAGE,
      EDGE_ROOM_PX,
      MAX_FIT_SCALE,
      this.viewInset(),
    ),
  );

  private readonly worldTransform = computed(() =>
    findWorldTransform(this.fit(), this.camera(), this.stageSize() ?? EMPTY_STAGE),
  );

  private readonly drawnTransform = computed(() =>
    findWorldTransform(this.fit(), this.drawnCamera(), this.stageSize() ?? EMPTY_STAGE),
  );

  protected readonly sceneShiftText = computed(() => {
    const live = this.worldTransform();
    const drawn = this.drawnTransform();
    const ratio = drawn.scale > 0 ? live.scale / drawn.scale : 1;
    const x = live.x - ratio * drawn.x;
    const y = live.y - ratio * drawn.y;
    if (Math.abs(ratio - 1) < 1e-9 && Math.abs(x) < 0.01 && Math.abs(y) < 0.01) {
      return 'none';
    }
    return `translate(${roundToHundredth(x).toString()}px, ${roundToHundredth(y).toString()}px) scale(${ratio.toFixed(5)})`;
  });

  private readonly cameraBounds = computed((): CameraBounds => {
    const stage = this.stageSize() ?? EMPTY_STAGE;
    return {
      stage,
      content: findContentBox(this.settledCircles(), this.fit(), stage),
      minZoom: this.isMap() ? MAP_MIN_ZOOM : 1,
      maxZoom: NETWORK_MAX_ZOOM,
    };
  });

  private readonly nodeScale = computed(() =>
    findNodeScale(this.fit().scale, this.camera().zoom, this.minNodeFit()),
  );
  private readonly drawnNodeScale = computed(() =>
    findNodeScale(this.fit().scale, this.drawnCamera().zoom, this.minNodeFit()),
  );

  protected readonly drawnTransformText = computed(() => {
    const transform = this.drawnTransform();
    return `translate(${roundToHundredth(transform.x).toString()} ${roundToHundredth(transform.y).toString()}) scale(${transform.scale.toFixed(5)})`;
  });

  protected readonly gridStyle = computed(() => {
    const transform = this.worldTransform();
    const spacing = findGridSpacing(transform.scale, GRID_BASE_UNITS, GRID_MIN_PX);
    const shift = (offset: number): number =>
      ((((offset + GRID_BLEED_PX) % spacing) + spacing) % spacing) - spacing;
    return {
      size: `${roundToHundredth(spacing).toString()}px ${roundToHundredth(spacing).toString()}px`,
      transform: `translate(${roundToTenth(shift(transform.x)).toString()}px, ${roundToTenth(shift(transform.y)).toString()}px)`,
    };
  });

  protected readonly hubLabels = computed((): readonly HubLabel[] => {
    const stage = this.stageSize();
    if (stage === null) {
      return [];
    }
    const transform = this.worldTransform();
    const nodeScale = this.nodeScale();
    const nodeById = this.index().nodeById;
    const hubs = this.sceneNodes().filter((node) => node.kind === 'brand');
    const badgeMinPx = this.hubBadgeMinPx();
    const badges = hubs.map((hub) => {
      const node = nodeById.get(hub.id);
      return {
        id: hub.id,
        text: node === undefined ? '' : findHubLabelText(node),
        point: toStagePoint(hub, transform),
        radius:
          findHubBadgeDiameter(
            hub.radius * transform.scale * nodeScale,
            badgeMinPx,
            this.hubBadgeMaxPx(),
          ) / 2,
      };
    });
    const badgeById = new Map(badges.map((badge) => [badge.id, badge]));
    return placeHubLabels(badges, stage).map((label) => {
      const node = nodeById.get(label.id);
      const count = node?.memberCount ?? 0;
      const badge = badgeById.get(label.id);
      const center = badge?.point ?? { x: label.x, y: label.y };
      const badgeSize = roundToTenth((badge?.radius ?? 0) * 2);
      const monogram = findBrandMonogram(node?.label ?? '');
      return {
        id: label.id,
        text: node?.label ?? '',
        brandId: node?.brandId ?? '',
        monogram,
        badgeTranslate: `${roundToTenth(center.x)}px ${roundToTenth(center.y)}px`,
        badgeSize,
        monogramSize: findMonogramFontSize(badgeSize, monogram),
        countText: formatCount(count),
        countNoun: count === 1 ? 'name' : 'names',
        translate: `${roundToTenth(label.x)}px ${roundToTenth(label.y)}px`,
        isCrowded: label.isCrowded,
      };
    });
  });

  protected readonly chip = computed((): FocusChip | null => {
    const focusId = this.drawnFocusId();
    const stage = this.stageSize();
    if (focusId === null || stage === null) {
      return null;
    }
    const node = this.drawnIndex().nodeById.get(focusId);
    const point = this.positions().get(focusId);
    if (
      node === undefined ||
      point === undefined ||
      node.kind === 'brand' ||
      !isRevealed(node, this.revealTime())
    ) {
      return null;
    }
    const place = this.placeBeside(node, point, stage);
    if (place === null) {
      return null;
    }
    return {
      kind: node.kind,
      label: node.label,
      riskLevel: node.riskLevel,
      riskScore: node.riskScore,
      signalKind: node.signalKind,
      memberCount: node.memberCount,
      ...place,
    };
  });

  protected readonly callout = computed((): ArrivalCallout | null => {
    const calloutId = this.calloutId();
    const stage = this.stageSize();
    if (calloutId === null || stage === null || calloutId === this.focusId()) {
      return null;
    }
    const node = this.index().nodeById.get(calloutId);
    const point = this.positions().get(calloutId);
    const sighting = this.network().sightings.find((item) => item.id === calloutId);
    if (node === undefined || point === undefined || sighting === undefined) {
      return null;
    }
    const place = this.placeBeside(node, point, stage);
    return place === null
      ? null
      : { id: calloutId, label: node.label, brandName: sighting.brandName, ...place };
  });

  protected readonly pulseRings = computed((): readonly PulseRing[] => {
    if (this.revealState() !== 'done' || this.motion.isReduced()) {
      return [];
    }
    const plan = this.foldPlan();
    const openBundleId = this.openBundleId();
    const toDrawnId = (id: string): string => findDrawnId(plan, openBundleId, id);
    const arrivals = new Set([...this.arrivalIds()].map(toDrawnId));
    const recent = [...this.recentIds()].map(toDrawnId);
    const positions = this.positions();
    const nodeById = this.drawnIndex().nodeById;
    const nodeScale = this.drawnNodeScale();
    const transform = this.drawnTransform();
    return [...new Set([...recent, ...arrivals])].flatMap((id): PulseRing[] => {
      const node = nodeById.get(id);
      const point = positions.get(id);
      if (node === undefined || point === undefined) {
        return [];
      }
      const isArrival = arrivals.has(id);
      const centre = toStagePoint(point, transform);
      const radius = findNodeRadius(node) * nodeScale * transform.scale;
      return [
        {
          id,
          left: roundToHundredth(centre.x - radius),
          top: roundToHundredth(centre.y - radius),
          diameter: roundToHundredth(radius * 2),
          riskLevel: node.riskLevel,
          delayMilliseconds: isArrival
            ? 0
            : -Math.round(unitHash(id, 5) * PULSE_PERIOD_MILLISECONDS),
          isArrival,
        },
      ];
    });
  });

  protected readonly readoutId = computed(() =>
    this.isMap() ? this.selectedId() : this.focusId(),
  );

  protected readonly readout = computed(() =>
    buildNetworkReadout(this.network(), this.index(), this.readoutId()),
  );

  private readonly candidateById = computed(
    () =>
      new Map((this.candidates() ?? []).map((candidate) => [candidate.candidate_id, candidate])),
  );

  protected readonly readoutAssessment = computed(() => {
    const readoutId = this.readoutId();
    return readoutId === null ? null : (this.candidateById().get(readoutId)?.assessment ?? null);
  });

  private readonly tieTable = linkedSignal<
    { readonly selectedId: string | null; readonly index: NetworkIndex; readonly isMap: boolean },
    TieTable | null
  >({
    source: () => ({ selectedId: this.selectedId(), index: this.index(), isMap: this.isMap() }),
    computation: (source, previous) => {
      if (!source.isMap || source.selectedId === null) {
        return null;
      }
      const kept = previous?.value ?? null;
      return kept !== null &&
        previous?.source.index === source.index &&
        isInTieTable(kept, source.selectedId)
        ? kept
        : buildTieTable(source.index, source.selectedId);
    },
  });

  protected readonly shownTieTable = this.tieTable.asReadonly();

  protected readonly isWideMap = computed(
    () => this.isMap() && (this.stageSize()?.width ?? 0) > MAP_SHEET_MAX_WIDTH_PX,
  );

  protected readonly hasDetails = computed(() => this.isWideMap() && this.selectedId() !== null);

  private readonly openInset = computed((): ViewInset => {
    const inset = this.viewInset();
    if (!this.hasDetails()) {
      return inset;
    }
    const detailsWidth = findTiePanelWidth(this.stageSize()?.width ?? 0);
    return { ...inset, right: detailsWidth + 2 * MAP_EDGE_PX };
  });

  protected readonly isFocusOutside = computed(() => {
    const readoutId = this.readoutId();
    return readoutId !== null && !this.index().nodeById.has(readoutId);
  });

  protected readonly isPinned = computed(() => {
    const readoutId = this.readoutId();
    return readoutId !== null && readoutId === this.selectedId();
  });

  protected readonly isAtRest = computed(() => isRestingCamera(this.camera()));
  protected readonly isAtMaxZoom = computed(() => this.camera().zoom >= NETWORK_MAX_ZOOM - 1e-6);
  protected readonly isAtMinZoom = computed(
    () => this.camera().zoom <= this.cameraBounds().minZoom + 1e-6,
  );
  protected readonly isReplayOpen = computed(() => {
    const state = this.revealState();
    return state === 'replaying' || state === 'paused';
  });

  protected readonly replayStep = computed(() =>
    Math.round(this.replayProgress() * SCRUBBER_STEPS),
  );

  protected readonly replayTimeText = computed(() => {
    const revealTime = this.revealTime();
    const shown = Number.isFinite(revealTime) ? revealTime : this.network().lastSeenAt;
    return formatDateTime(new Date(shown).toISOString());
  });

  protected readonly revealedCount = computed(() =>
    countRevealedCandidates(this.network(), this.revealTime()),
  );

  protected readonly updatedText = computed(() => {
    const publishedAt = this.publishedAt();
    if (publishedAt === null) {
      return null;
    }
    const ago = formatTimeAgo(publishedAt, this.live.checkedAt() ?? this.clock.now());
    return this.liveStatus() === null ? `Updated ${ago}` : `Scores updated ${ago}`;
  });

  protected readonly mapQueryParams = computed(() => buildMapQueryParams(this.selectedId()));

  protected readonly summaryText = computed(() => describeMapSummary(this.network(), this.scope()));

  protected readonly stageLabel = computed(() => {
    const network = this.network();
    const campaigns = network.campaignCount;
    const which = this.scope() === 'signal' ? ' with signs of phishing' : '';
    return (
      `Network of ${this.candidatesText(network.candidateCount)}${which} across ` +
      `${formatCount(network.brandCount)} brand${network.brandCount === 1 ? '' : 's'}, with ` +
      `${formatCount(network.signalCount)} shared signal${network.signalCount === 1 ? '' : 's'} ` +
      `tying ${formatCount(campaigns)} campaign${campaigns === 1 ? '' : 's'}. ` +
      (network.sightings.length > 0
        ? `${formatCount(network.sightings.length)} more just seen on the certificate stream, not scored yet. `
        : '') +
      (this.hasBundles()
        ? 'Linked names, and names older than a week, are drawn as numbered groups. '
        : '') +
      'Arrow keys pan, plus and minus zoom, and 0 shows the whole network.'
    );
  });

  constructor() {
    const destroyRef = inject(DestroyRef);
    const document = this.host.nativeElement.ownerDocument;
    const onFullscreenChange = (): void => {
      this.isFullscreen.set(document.fullscreenElement === this.host.nativeElement);
      this.resetGestures();
    };
    document.addEventListener('fullscreenchange', onFullscreenChange);
    destroyRef.onDestroy(() => {
      const view = document.defaultView;
      if (this.frameHandle !== null) {
        view?.cancelAnimationFrame(this.frameHandle);
      }
      if (this.wheelHintTimer !== null) {
        view?.clearTimeout(this.wheelHintTimer);
      }
      if (this.calloutTimer !== null) {
        view?.clearTimeout(this.calloutTimer);
      }
      document.removeEventListener('fullscreenchange', onFullscreenChange);
      if (document.fullscreenElement === this.host.nativeElement) {
        document.exitFullscreen().catch(() => undefined);
      }
    });

    effect((onCleanup) => {
      const element = this.stage()?.nativeElement;
      if (element === undefined) {
        return;
      }
      const view = element.ownerDocument.defaultView;
      const measure = (): void => {
        this.stageSize.set({ width: element.clientWidth, height: element.clientHeight });
      };
      if (!view || !('ResizeObserver' in view)) {
        measure();
        return;
      }
      const observer = new view.ResizeObserver(measure);
      observer.observe(element);
      onCleanup(() => {
        observer.disconnect();
      });
    });

    effect(() => {
      const network = this.network();
      const drawn = this.drawnNetwork();
      const view = this.layoutView();
      if (view === null) {
        return;
      }
      untracked(() => {
        this.layOut(network, drawn, view);
      });
    });

    effect(() => {
      const nodeId = this.framedId();
      const stage = this.stageSize();
      if (nodeId === null || stage === null) {
        return;
      }
      if (!this.positions().has(nodeId)) {
        const isFolded = this.foldPlan().bundleIdByNodeId.has(nodeId);
        untracked(() => {
          if (isFolded && !this.hasFramedNode) {
            this.selectNode(nodeId);
          }
        });
        return;
      }
      untracked(() => {
        if (!this.hasFramedNode) {
          this.hasFramedNode = true;
          this.selectNode(nodeId);
          this.setOpeningFrame(nodeId, stage);
        }
      });
    });

    effect(() => {
      const stage = this.stageSize();
      this.settledCircles();
      untracked(() => {
        this.keepOpeningFrame(stage);
      });
    });

    effect(() => {
      const stage = this.stageSize();
      if (!this.isMap() || stage === null || !(stage.width > 0)) {
        return;
      }
      const isNarrow = stage.width <= MAP_SHEET_MAX_WIDTH_PX;
      untracked(() => {
        if (!this.hasToggledPanel && isNarrow !== this.isPanelSizedNarrow) {
          this.isPanelSizedNarrow = isNarrow;
          this.isPanelClosed.set(isNarrow);
        }
      });
    });

    effect(() => {
      if (this.isMap() && this.selectedId() !== null) {
        untracked(() => {
          this.isPanelClosed.set(false);
        });
      }
    });

    const injector = inject(Injector);
    effect(() => {
      if (!this.isLaidOut() || this.areLogosReady()) {
        return;
      }
      afterNextRender(
        () => {
          void waitForImages(this.host.nativeElement, LOGO_WAIT_MILLISECONDS).then(() => {
            if (destroyRef.destroyed) {
              return;
            }
            this.areLogosReady.set(true);
            this.opened.emit();
          });
        },
        { injector },
      );
    });

    effect(() => {
      if (this.revealState() !== 'waiting') {
        return;
      }
      if (this.motion.isReduced() || hasRevealedThisSession(this.host.nativeElement)) {
        untracked(() => {
          this.revealState.set('done');
        });
        return;
      }
      if (!this.inView.isInView() || this.positions().size === 0 || !this.areLogosReady()) {
        return;
      }
      untracked(() => {
        markRevealedThisSession(this.host.nativeElement);
        this.revealProgress.set(0);
        this.revealState.set('revealing');
        this.requestFrame();
      });
    });
  }

  protected signalIcon(kind: SignalKind | null): string {
    return kind ? SIGNAL_KIND_ICONS[kind] : 'pi pi-circle';
  }

  protected signalValue(kind: SignalKind | null, value: string): string {
    return formatSignalValue(kind, value, findBrandNameIn(this.index()));
  }

  protected candidatesText(count: number): string {
    return `${formatCount(count)} domain${count === 1 ? '' : 's'}`;
  }

  protected nodeState(nodeId: string): NodeState | null {
    const lit = this.lit();
    if (lit === null) {
      return null;
    }
    if (nodeId === lit.focusId) {
      return 'focus';
    }
    return lit.nodeIds.has(nodeId) ? 'lit' : null;
  }

  protected selectNode(nodeId: string): void {
    this.selectedId.set(nodeId);
  }

  protected clearSelection(): void {
    this.selectedId.set(null);
  }

  protected focusNode(nodeId: string): void {
    if (this.isReplayOpen()) {
      this.stopReplay();
    }
    this.selectNode(nodeId);
    if (this.positions().has(nodeId)) {
      this.centreOn(nodeId);
    } else {
      this.awaitedFrameId = nodeId;
    }
  }

  private openBundle(bundleId: string): void {
    this.clearSelection();
    this.hoveredId.set(null);
    this.awaitedFrameId = bundleId;
    this.openBundleId.set(bundleId);
  }

  private canStepBack(): boolean {
    return this.selectedId() !== null || this.openBundleId() !== null;
  }

  private stepBack(): void {
    if (this.selectedId() === null) {
      this.openBundleId.set(null);
    } else {
      this.clearSelection();
    }
  }

  protected onLabelEnter(nodeId: string): void {
    this.hoveredId.set(nodeId);
  }

  protected onLabelLeave(nodeId: string): void {
    if (this.hoveredId() === nodeId) {
      this.hoveredId.set(null);
    }
  }

  protected zoomBy(factor: number): void {
    const stage = this.stageSize();
    if (stage === null) {
      return;
    }
    const from = this.cameraEase?.to ?? this.camera();
    this.easeCamera(
      zoomCamera(from, factor, findViewMiddle(stage, this.openInset()), this.cameraBounds()),
    );
  }

  protected resetView(): void {
    if (this.selectedId() === null) {
      this.openBundleId.set(null);
    }
    this.easeCamera(RESTING_CAMERA);
  }

  protected toggleFullscreen(): void {
    const element = this.host.nativeElement;
    const document = element.ownerDocument;
    if (document.fullscreenElement === element) {
      document.exitFullscreen().catch(() => undefined);
    } else {
      element.requestFullscreen().catch(() => undefined);
    }
  }

  protected onHostKeydown(event: KeyboardEvent): void {
    if (event.key === 'Escape' && !event.defaultPrevented && this.canStepBack()) {
      event.preventDefault();
      this.stepBack();
    }
  }

  protected togglePanel(): void {
    this.hasToggledPanel = true;
    this.isPanelClosed.update((isClosed) => !isClosed);
  }

  protected setScope(scope: NetworkScope): void {
    this.scope.set(scope);
    const selectedId = this.selectedId();
    if (selectedId !== null && !this.index().nodeById.has(selectedId)) {
      this.clearSelection();
    }
  }

  protected startReplay(): void {
    this.replayProgress.set(0);
    this.revealState.set('replaying');
    this.requestFrame();
  }

  protected toggleReplay(): void {
    if (this.revealState() === 'replaying') {
      this.revealState.set('paused');
      return;
    }
    if (this.replayProgress() >= 1) {
      this.replayProgress.set(0);
    }
    this.revealState.set('replaying');
    this.requestFrame();
  }

  protected stopReplay(): void {
    this.revealState.set('done');
  }

  protected onScrub(event: Event): void {
    const value = event.target instanceof HTMLInputElement ? Number(event.target.value) : 0;
    this.replayProgress.set(Math.min(1, Math.max(0, value / SCRUBBER_STEPS)));
    this.revealState.set('paused');
  }

  protected onPointerDown(event: PointerEvent): void {
    if (event.button !== 0 || isOnControl(event.target)) {
      return;
    }
    this.isWheelArmed.set(true);
    this.panGlide = null;
    this.panSamples = [];
    this.isSliding.set(false);
    const point = this.toStagePoint(event);
    this.activePointers.set(event.pointerId, point);
    if (this.activePointers.size === 2) {
      this.startPinch();
      return;
    }
    if (this.activePointers.size > 2 || this.gesture !== null) {
      return;
    }
    const nodeId = this.findNodeAtPoint(point);
    this.gesture = {
      pointerId: event.pointerId,
      start: point,
      press: nodeId === null ? { kind: 'background' } : { kind: 'node', id: nodeId },
      startCamera: this.camera(),
      hasMoved: false,
    };
  }

  protected onPointerMove(event: PointerEvent): void {
    const point = this.toStagePoint(event);
    if (this.activePointers.has(event.pointerId)) {
      this.activePointers.set(event.pointerId, point);
    }
    if (this.pinch !== null) {
      this.movePinch();
      return;
    }
    const gesture = this.gesture;
    if (gesture?.pointerId !== event.pointerId) {
      if (event.pointerType !== 'touch' && !isOnControl(event.target)) {
        this.hoveredId.set(this.findNodeAtPoint(point));
      }
      return;
    }
    const deltaX = point.x - gesture.start.x;
    const deltaY = point.y - gesture.start.y;
    if (!gesture.hasMoved) {
      if (Math.hypot(deltaX, deltaY) < DRAG_THRESHOLD_PX) {
        return;
      }
      gesture.hasMoved = true;
      this.stage()?.nativeElement.setPointerCapture(event.pointerId);
      if (gesture.press.kind === 'node') {
        this.startDrag(gesture.press.id);
      } else {
        this.isPanning.set(true);
        this.isSliding.set(true);
      }
    }
    if (gesture.press.kind === 'node') {
      this.dragTo(gesture.press.id, point);
    } else {
      this.cameraEase = null;
      this.recordPanSample(point, event.timeStamp);
      this.camera.set(panCamera(gesture.startCamera, deltaX, deltaY, this.cameraBounds()));
    }
  }

  protected onPointerUp(event: PointerEvent): void {
    this.activePointers.delete(event.pointerId);
    if (this.pinch !== null) {
      if (this.activePointers.size < 2) {
        this.pinch = null;
      }
      return;
    }
    const gesture = this.gesture;
    if (gesture?.pointerId !== event.pointerId) {
      return;
    }
    this.endGesture(gesture);
    if (gesture.hasMoved) {
      if (gesture.press.kind === 'background') {
        this.startPanGlide(event.timeStamp);
      }
      return;
    }
    if (gesture.press.kind === 'background') {
      this.stepBack();
    } else if (this.foldPlan().bundleById.has(gesture.press.id)) {
      this.openBundle(gesture.press.id);
    } else {
      this.selectNode(gesture.press.id);
    }
  }

  protected onPointerCancel(event: PointerEvent): void {
    this.activePointers.delete(event.pointerId);
    if (this.activePointers.size < 2) {
      this.pinch = null;
    }
    const gesture = this.gesture;
    if (gesture?.pointerId === event.pointerId) {
      this.endGesture(gesture);
    }
  }

  protected onPointerLeave(): void {
    this.isWheelArmed.set(false);
    if (this.draggedId() === null) {
      this.hoveredId.set(null);
    }
  }

  protected onWheel(event: WheelEvent): void {
    const stage = this.stageSize();
    if (stage === null) {
      return;
    }
    if (!shouldWheelZoom(event, this.isMap() || this.isWheelArmed())) {
      this.showWheelHint();
      return;
    }
    event.preventDefault();
    this.cameraEase = null;
    this.panGlide = null;
    this.isSliding.set(false);
    const pixels = event.deltaMode === 1 ? event.deltaY * WHEEL_LINE_PX : event.deltaY;
    this.camera.set(
      zoomCamera(
        this.camera(),
        Math.exp(-pixels * WHEEL_ZOOM_RATE),
        this.toStagePoint(event),
        this.cameraBounds(),
      ),
    );
  }

  protected onDoubleClick(event: MouseEvent): void {
    const stage = this.stageSize();
    if (stage === null || isOnControl(event.target)) {
      return;
    }
    const from = this.cameraEase?.to ?? this.camera();
    this.easeCamera(
      zoomCamera(from, DOUBLE_CLICK_ZOOM, this.toStagePoint(event), this.cameraBounds()),
    );
  }

  protected onStageKeydown(event: KeyboardEvent): void {
    const stage = this.stageSize();
    if (stage === null) {
      return;
    }
    const panByKey: Readonly<Record<string, readonly [number, number]>> = {
      ArrowLeft: [PAN_STEP_PX, 0],
      ArrowRight: [-PAN_STEP_PX, 0],
      ArrowUp: [0, PAN_STEP_PX],
      ArrowDown: [0, -PAN_STEP_PX],
    };
    const pan = panByKey[event.key];
    if (pan !== undefined) {
      event.preventDefault();
      this.easeCamera(
        panCamera(this.cameraEase?.to ?? this.camera(), pan[0], pan[1], this.cameraBounds()),
      );
    } else if (event.key === '+' || event.key === '=') {
      event.preventDefault();
      this.zoomBy(ZOOM_STEP);
    } else if (event.key === '-') {
      event.preventDefault();
      this.zoomBy(1 / ZOOM_STEP);
    } else if (event.key === '0') {
      event.preventDefault();
      this.resetView();
    } else if (event.key === 'Escape' && this.canStepBack()) {
      event.preventDefault();
      event.stopPropagation();
      this.stepBack();
    }
  }

  private layOut(network: NetworkModel, drawn: NetworkModel, view: StageSize): void {
    const previousModel = this.laidOutModel;
    const shown = this.findShownPositions();
    const previousPositions = seedPositions(drawn, this.foldPlan(), shown);
    const hasPrevious = previousPositions.size > 0;
    const isReshaped = view !== this.laidOutView;
    const newIds = drawn.nodes.map((node) => node.id).filter((id) => !shown.has(id));
    const isKept =
      hasPrevious && !isReshaped && newIds.length <= drawn.nodes.length * MAX_NEW_NODE_SHARE;
    this.laidOutModel = network;
    this.laidOutView = view;
    const layout = new NetworkLayout(drawn, {
      previous: hasPrevious && !isReshaped ? previousPositions : null,
      aspectRatio: view.width / view.height,
    });
    layout.limitMotionTo(isKept ? new Set(newIds) : null);
    layout.settle();
    layout.limitMotionTo(null);
    const tidied = tidyNetwork(drawn, layout.readPositions(), {
      view,
      room: EDGE_ROOM_PX,
      maxScale: MAX_FIT_SCALE,
      badgeMinPx: this.hubBadgeMinPx(),
      badgeMaxPx: this.hubBadgeMaxPx(),
      obstacles: this.isMap() ? findMapObstacles(this.stageSize() ?? EMPTY_STAGE) : [],
      frame: isKept ? this.settledCircles() : null,
    });
    layout.moveTo(tidied.positions);
    this.layout = layout;
    this.isLayoutRunning = false;
    this.draggedId.set(null);
    this.gesture = null;
    const settled = layout.readPositions();
    this.settledCircles.set(tidied.frame);
    this.minNodeFit.set(tidied.minNodeFit);
    this.noteArrivals(previousModel, network);
    if (hasPrevious && !this.motion.isReduced() && this.revealState() !== 'waiting') {
      this.glide = {
        from: this.findGlideStarts(
          drawn,
          seedPositions(drawn, this.foldPlan(), this.positions()),
          settled,
        ),
        to: settled,
        frame: 0,
      };
      this.requestFrame();
    } else {
      this.glide = null;
      this.positions.set(settled);
    }
    this.frameAwaited();
  }

  private findShownPositions(): ReadonlyMap<string, StagePoint> {
    const shown = this.glide?.to ?? this.positions();
    const before = this.positionsBeforeOpening;
    if (this.openBundleId() !== null) {
      this.positionsBeforeOpening = before ?? shown;
      return shown;
    }
    this.positionsBeforeOpening = null;
    return before === null ? shown : new Map([...shown, ...before]);
  }

  private frameAwaited(): void {
    const awaitedId = this.awaitedFrameId;
    const stage = this.stageSize();
    this.awaitedFrameId = null;
    if (awaitedId === null || stage === null) {
      return;
    }
    const bundle = this.foldPlan().bundleById.get(awaitedId);
    if (bundle === undefined) {
      this.centreOn(awaitedId);
    } else {
      const ids = [...bundle.members.map((member) => member.id), ...bundle.signalIds];
      this.easeCamera(this.frameNodes(ids, stage));
    }
  }

  private noteArrivals(previousModel: NetworkModel | null, network: NetworkModel): void {
    const data = { graph: this.graph(), candidates: this.candidates() };
    const isNewData =
      data.graph !== this.laidOutData.graph || data.candidates !== this.laidOutData.candidates;
    this.laidOutData = data;
    const announced = this.arrivalIds();
    const published = isNewData ? findArrivals(previousModel, network) : new Set<string>();
    const sighted = findSightingArrivals(announced, network);
    const arrived = [...published, ...sighted.map((sighting) => sighting.id)].filter(
      (id) => !announced.has(id),
    );
    if (arrived.length > 0) {
      this.arrivalIds.set(new Set([...announced, ...arrived]));
    }
    const newest = sighted[0];
    if (newest !== undefined) {
      this.showCallout(newest.id);
    }
  }

  private showCallout(nodeId: string): void {
    const view = this.host.nativeElement.ownerDocument.defaultView;
    if (!view) {
      return;
    }
    this.calloutId.set(nodeId);
    if (this.calloutTimer !== null) {
      view.clearTimeout(this.calloutTimer);
    }
    this.calloutTimer = view.setTimeout(() => {
      this.calloutTimer = null;
      this.calloutId.set(null);
    }, CALLOUT_MILLISECONDS);
  }

  private findGlideStarts(
    network: NetworkModel,
    previous: ReadonlyMap<string, StagePoint>,
    settled: ReadonlyMap<string, StagePoint>,
  ): Map<string, StagePoint> {
    const starts = new Map<string, StagePoint>();
    for (const node of network.nodes) {
      const known = previous.get(node.id);
      const hubId = node.brandId === null ? null : brandHubId(node.brandId);
      const hub = hubId === null ? undefined : (previous.get(hubId) ?? settled.get(hubId));
      const isName = node.kind === 'candidate' || node.kind === 'sighting';
      const start = known ?? (isName ? hub : undefined) ?? settled.get(node.id);
      if (start !== undefined) {
        starts.set(node.id, start);
      }
    }
    return starts;
  }

  private requestFrame(): void {
    const view = this.host.nativeElement.ownerDocument.defaultView;
    if (this.frameHandle !== null || !view) {
      return;
    }
    this.frameHandle = view.requestAnimationFrame(() => {
      this.frameHandle = null;
      this.advanceFrame();
    });
  }

  private advanceFrame(): void {
    const isRevealing = this.advanceReveal();
    const isReplaying = this.advanceReplay();
    const isEasing = this.advanceCamera();
    const isGliding = this.advancePanGlide();
    const isMoving = this.advanceLayout();
    if (isRevealing || isReplaying || isEasing || isGliding || isMoving) {
      this.requestFrame();
    }
  }

  private advanceReveal(): boolean {
    if (this.revealState() !== 'revealing') {
      return false;
    }
    const progress = Math.min(1, this.revealProgress() + 1 / REVEAL_FRAMES);
    this.revealProgress.set(progress);
    if (progress >= 1) {
      this.revealState.set('done');
      return false;
    }
    return true;
  }

  private advanceReplay(): boolean {
    if (this.revealState() !== 'replaying') {
      return false;
    }
    const progress = Math.min(1, this.replayProgress() + 1 / REPLAY_FRAMES);
    this.replayProgress.set(progress);
    if (progress >= 1) {
      this.revealState.set('paused');
      return false;
    }
    return true;
  }

  private advanceCamera(): boolean {
    const ease = this.cameraEase;
    if (ease === null) {
      return false;
    }
    ease.frame += 1;
    this.camera.set(
      blendCameras(ease.from, ease.to, easeOutCubic(ease.frame / CAMERA_EASE_FRAMES)),
    );
    if (ease.frame >= CAMERA_EASE_FRAMES) {
      this.cameraEase = null;
      this.isSliding.set(false);
      return false;
    }
    return true;
  }

  private advancePanGlide(): boolean {
    const velocity = this.panGlide;
    if (velocity === null) {
      return false;
    }
    const before = this.camera();
    const after = panCamera(before, velocity.x, velocity.y, this.cameraBounds());
    this.camera.set(after);
    const hasMoved =
      Math.abs(after.panX - before.panX) > 0.01 || Math.abs(after.panY - before.panY) > 0.01;
    this.panGlide = hasMoved ? slowGlide(velocity) : null;
    if (this.panGlide === null) {
      this.isSliding.set(false);
    }
    return this.panGlide !== null;
  }

  private recordPanSample(point: StagePoint, time: number): void {
    this.panSamples.push({ x: point.x, y: point.y, time });
    while (
      this.panSamples.length > 2 &&
      time - (this.panSamples[0]?.time ?? time) > FLICK_SAMPLE_MILLISECONDS * 2
    ) {
      this.panSamples.shift();
    }
  }

  private startPanGlide(releaseTime: number): void {
    const velocity = this.motion.isReduced()
      ? null
      : findFlickVelocity(this.panSamples, releaseTime);
    this.panSamples = [];
    this.panGlide = velocity;
    if (velocity === null) {
      this.isSliding.set(false);
    } else {
      this.requestFrame();
    }
  }

  private advanceLayout(): boolean {
    const glide = this.glide;
    if (glide !== null) {
      glide.frame += 1;
      this.positions.set(
        blendPositions(glide.from, glide.to, easeOutCubic(glide.frame / GLIDE_FRAMES)),
      );
      if (glide.frame < GLIDE_FRAMES) {
        return true;
      }
      this.glide = null;
      return false;
    }
    const layout = this.layout;
    if (layout === null || !this.isLayoutRunning) {
      return false;
    }
    layout.step(DRAG_TICKS_PER_FRAME);
    this.positions.set(layout.readPositions());
    if (!layout.isWarm && this.draggedId() === null) {
      this.isLayoutRunning = false;
      layout.limitMotionTo(null);
      return false;
    }
    return true;
  }

  private finishGlide(): void {
    const glide = this.glide;
    if (glide !== null) {
      this.glide = null;
      this.positions.set(glide.to);
    }
  }

  private startDrag(nodeId: string): void {
    this.finishGlide();
    this.draggedId.set(nodeId);
    this.layout?.limitMotionTo(findLitSet(this.drawnIndex(), nodeId)?.nodeIds ?? new Set([nodeId]));
  }

  private dragTo(nodeId: string, point: StagePoint): void {
    const layout = this.layout;
    if (layout === null) {
      return;
    }
    layout.hold(nodeId, toLayoutPoint(point, this.worldTransform()));
    this.positions.set(layout.readPositions());
    if (!this.motion.isReduced()) {
      layout.reheat(DRAG_REHEAT);
      this.isLayoutRunning = true;
      this.requestFrame();
    }
  }

  private endGesture(gesture: PointerGesture): void {
    this.gesture = null;
    this.isPanning.set(false);
    const element = this.stage()?.nativeElement;
    if (element?.hasPointerCapture(gesture.pointerId) === true) {
      element.releasePointerCapture(gesture.pointerId);
    }
    if (gesture.hasMoved && gesture.press.kind === 'node') {
      this.layout?.letGo(gesture.press.id);
      this.draggedId.set(null);
      if (this.motion.isReduced()) {
        this.layout?.limitMotionTo(null);
      } else {
        this.isLayoutRunning = true;
        this.requestFrame();
      }
    }
  }

  private resetGestures(): void {
    this.panGlide = null;
    this.panSamples = [];
    this.isSliding.set(false);
    const gesture = this.gesture;
    if (gesture?.press.kind === 'node') {
      this.layout?.letGo(gesture.press.id);
      this.layout?.limitMotionTo(null);
    }
    this.gesture = null;
    this.pinch = null;
    this.activePointers.clear();
    this.draggedId.set(null);
    this.hoveredId.set(null);
    this.isPanning.set(false);
  }

  private startPinch(): void {
    const [first, second] = [...this.activePointers.values()];
    const gesture = this.gesture;
    if (first === undefined || second === undefined) {
      return;
    }
    if (gesture !== null) {
      this.endGesture(gesture);
    }
    this.cameraEase = null;
    this.panGlide = null;
    this.isSliding.set(false);
    this.pinch = {
      startDistance: Math.max(1, findDistance(first, second)),
      startMiddle: findMiddle(first, second),
      startCamera: this.camera(),
    };
  }

  private movePinch(): void {
    const pinch = this.pinch;
    const stage = this.stageSize();
    const [first, second] = [...this.activePointers.values()];
    if (pinch === null || stage === null || first === undefined || second === undefined) {
      return;
    }
    const middle = findMiddle(first, second);
    const bounds = this.cameraBounds();
    const zoomed = zoomCamera(
      pinch.startCamera,
      findDistance(first, second) / pinch.startDistance,
      pinch.startMiddle,
      bounds,
    );
    this.camera.set(
      panCamera(zoomed, middle.x - pinch.startMiddle.x, middle.y - pinch.startMiddle.y, bounds),
    );
  }

  private easeCamera(goal: GraphCamera): void {
    this.panGlide = null;
    if (this.motion.isReduced()) {
      this.cameraEase = null;
      this.isSliding.set(false);
      this.camera.set(goal);
      return;
    }
    const from = this.camera();
    this.isSliding.set(goal.zoom === from.zoom);
    this.cameraEase = { from, to: goal, frame: 0 };
    this.requestFrame();
  }

  private setOpeningFrame(nodeId: string, stage: StageSize): void {
    const camera = this.frameAround(nodeId, stage);
    this.openingFrame = { nodeId, camera };
    this.camera.set(camera);
  }

  private keepOpeningFrame(stage: StageSize | null): void {
    const opening = this.openingFrame;
    if (opening === null || stage === null) {
      return;
    }
    const isUntouched = this.camera() === opening.camera && this.selectedId() === opening.nodeId;
    if (!isUntouched) {
      this.openingFrame = null;
      return;
    }
    if (this.findSettledPositions().has(opening.nodeId)) {
      this.setOpeningFrame(opening.nodeId, stage);
    }
  }

  private findSettledPositions(): ReadonlyMap<string, StagePoint> {
    return this.glide?.to ?? this.positions();
  }

  private frameAround(nodeId: string, stage: StageSize): GraphCamera {
    const litIds = findLitSet(this.drawnIndex(), nodeId)?.nodeIds;
    return this.frameNodes([...(litIds ?? [nodeId])], stage);
  }

  private frameNodes(ids: readonly string[], stage: StageSize): GraphCamera {
    const index = this.drawnIndex();
    const positions = this.findSettledPositions();
    const circles = ids.flatMap((id) => {
      const point = positions.get(id);
      const node = index.nodeById.get(id);
      return point === undefined || node === undefined
        ? []
        : [{ x: point.x, y: point.y, radius: findNodeRadius(node) }];
    });
    const labelRoom = Math.max(
      0,
      ...ids.flatMap((id) => {
        const node = index.nodeById.get(id);
        return node?.kind === 'brand' ? [estimateHubLabelWidth(findHubLabelText(node)) / 2] : [];
      }),
    );
    return frameCircles(
      circles,
      this.fit(),
      { ...this.cameraBounds(), stage },
      Math.max(FRAME_ROOM_PX, labelRoom),
      FRAME_MAX_ZOOM,
      this.openInset(),
    );
  }

  private centreOn(nodeId: string): void {
    const point = this.findSettledPositions().get(nodeId);
    const stage = this.stageSize();
    if (point === undefined || stage === null) {
      return;
    }
    const fit = this.fit();
    const fitted = {
      x: fit.to.x + (point.x - fit.from.x) * fit.scale,
      y: fit.to.y + (point.y - fit.from.y) * fit.scale,
    };
    const zoom = Math.max(this.camera().zoom, FOCUS_ZOOM);
    this.easeCamera(
      centreCamera(fitted, findViewMiddle(stage, this.openInset()), zoom, this.cameraBounds()),
    );
  }

  private placeBeside(
    node: NetworkNode,
    point: StagePoint,
    stage: StageSize,
  ): { readonly translate: string; readonly isFlipped: boolean } | null {
    const transform = this.worldTransform();
    const at = toStagePoint(point, transform);
    if (at.x < 0 || at.y < 0 || at.x > stage.width || at.y > stage.height) {
      return null;
    }
    const radius = findNodeRadius(node) * transform.scale * this.nodeScale();
    const isFlipped = at.x > stage.width * CHIP_FLIP_SHARE;
    const gap = radius + CHIP_GAP_PX;
    return {
      translate: `${roundToTenth(isFlipped ? at.x - gap : at.x + gap)}px ${roundToTenth(at.y)}px`,
      isFlipped,
    };
  }

  private showWheelHint(): void {
    const view = this.host.nativeElement.ownerDocument.defaultView;
    if (!view) {
      return;
    }
    this.isWheelHintShown.set(true);
    if (this.wheelHintTimer !== null) {
      view.clearTimeout(this.wheelHintTimer);
    }
    this.wheelHintTimer = view.setTimeout(() => {
      this.wheelHintTimer = null;
      this.isWheelHintShown.set(false);
    }, WHEEL_HINT_MILLISECONDS);
  }

  private findNodeAtPoint(point: StagePoint): string | null {
    const transform = this.worldTransform();
    const nodeScale = this.nodeScale();
    const badgeMinPx = this.hubBadgeMinPx();
    const drawn: DrawnNode[] = this.sceneNodes().map((node) => {
      const radius = node.radius * transform.scale * nodeScale;
      return {
        id: node.id,
        kind: node.kind,
        point: toStagePoint(node, transform),
        radius:
          node.kind === 'brand'
            ? findHubBadgeDiameter(radius, badgeMinPx, this.hubBadgeMaxPx()) / 2
            : radius,
      };
    });
    return findNodeAt(drawn, point);
  }

  private toStagePoint(event: MouseEvent): StagePoint {
    const element = this.stage()?.nativeElement;
    if (element === undefined) {
      return { x: 0, y: 0 };
    }
    const box = element.getBoundingClientRect();
    const scale = element.clientWidth > 0 ? box.width / element.clientWidth : 1;
    return { x: (event.clientX - box.left) / scale, y: (event.clientY - box.top) / scale };
  }
}
