import type {
  GraphCamera,
  StageSize,
  StageBox,
  CameraBounds,
  LayoutCircle,
  LayoutFit,
  ViewInset,
  StagePoint,
} from '../models/graph-camera.models';
import { NO_INSET, RESTING_CAMERA } from '../constants/graph-camera.constants';

const KEPT_SHARE = 0.25;

/** The whole stage as a box: where a network that fills it lies. */
export function findStageBox(stage: StageSize): StageBox {
  return { left: 0, top: 0, right: stage.width, bottom: stage.height };
}

/** Bounds where the network fills the stage at rest, for a stage on its own (and for tests). */
export function boundsOfStage(stage: StageSize, minZoom: number, maxZoom: number): CameraBounds {
  return { stage, content: findStageBox(stage), minZoom, maxZoom };
}

/** Where the circles of a layout lie on the stage at rest, through the fit; the stage if none. */
export function findContentBox(
  circles: readonly LayoutCircle[],
  fit: LayoutFit,
  stage: StageSize,
): StageBox {
  if (circles.length === 0) {
    return findStageBox(stage);
  }
  let left = Number.POSITIVE_INFINITY;
  let top = Number.POSITIVE_INFINITY;
  let right = Number.NEGATIVE_INFINITY;
  let bottom = Number.NEGATIVE_INFINITY;
  for (const circle of circles) {
    left = Math.min(left, circle.x - circle.radius);
    top = Math.min(top, circle.y - circle.radius);
    right = Math.max(right, circle.x + circle.radius);
    bottom = Math.max(bottom, circle.y + circle.radius);
  }
  return {
    left: fit.to.x + (left - fit.from.x) * fit.scale,
    top: fit.to.y + (top - fit.from.y) * fit.scale,
    right: fit.to.x + (right - fit.from.x) * fit.scale,
    bottom: fit.to.y + (bottom - fit.from.y) * fit.scale,
  };
}

/** The middle of the part of the stage the reader can see. */
export function findViewMiddle(stage: StageSize, inset: ViewInset): StagePoint {
  return {
    x: inset.left + Math.max(0, stage.width - inset.left - inset.right) / 2,
    y: inset.top + Math.max(0, stage.height - inset.top - inset.bottom) / 2,
  };
}

/**
 * The camera, zoomed to `zoom`, that puts a fitted point (stage pixels at rest) on `goal`, as far
 * as the bounds let it.
 */
export function centreCamera(
  fitted: StagePoint,
  goal: StagePoint,
  zoom: number,
  bounds: CameraBounds,
): GraphCamera {
  const centreX = bounds.stage.width / 2;
  const centreY = bounds.stage.height / 2;
  return panCamera(
    { zoom, panX: 0, panY: 0 },
    goal.x - centreX - (fitted.x - centreX) * zoom,
    goal.y - centreY - (fitted.y - centreY) * zoom,
    bounds,
  );
}
/** Where a layout point is drawn on the stage. */
export function placeOnStage(
  point: StagePoint,
  fit: LayoutFit,
  camera: GraphCamera,
  stage: StageSize,
): StagePoint {
  const fittedX = fit.to.x + (point.x - fit.from.x) * fit.scale;
  const fittedY = fit.to.y + (point.y - fit.from.y) * fit.scale;
  const centreX = stage.width / 2;
  const centreY = stage.height / 2;
  return {
    x: centreX + (fittedX - centreX) * camera.zoom + camera.panX,
    y: centreY + (fittedY - centreY) * camera.zoom + camera.panY,
  };
}

/**
 * Zooms by `factor`, within the bounds' zoom range, keeping the point under `anchor` where it is.
 */
export function zoomCamera(
  camera: GraphCamera,
  factor: number,
  anchor: StagePoint,
  bounds: CameraBounds,
): GraphCamera {
  const zoom = clamp(camera.zoom * factor, bounds.minZoom, bounds.maxZoom);
  const centreX = bounds.stage.width / 2;
  const centreY = bounds.stage.height / 2;
  const fittedX = centreX + (anchor.x - centreX - camera.panX) / camera.zoom;
  const fittedY = centreY + (anchor.y - centreY - camera.panY) / camera.zoom;
  return keepInView(
    {
      zoom,
      panX: anchor.x - centreX - (fittedX - centreX) * zoom,
      panY: anchor.y - centreY - (fittedY - centreY) * zoom,
    },
    bounds,
  );
}

/**
 * Moves the view by a drag of (deltaX, deltaY) pixels, at any zoom, keeping part of the network in
 * view.
 */
export function panCamera(
  camera: GraphCamera,
  deltaX: number,
  deltaY: number,
  bounds: CameraBounds,
): GraphCamera {
  return keepInView(
    { zoom: camera.zoom, panX: camera.panX + deltaX, panY: camera.panY + deltaY },
    bounds,
  );
}

/** The camera part of the way from `from` to `to`, for progress 0 to 1. */
export function blendCameras(from: GraphCamera, to: GraphCamera, progress: number): GraphCamera {
  const share = clamp(progress, 0, 1);
  if (share === 1) {
    return to;
  }
  return {
    zoom: from.zoom + (to.zoom - from.zoom) * share,
    panX: from.panX + (to.panX - from.panX) * share,
    panY: from.panY + (to.panY - from.panY) * share,
  };
}

/**
 * The camera that frames some circles (layout points and radii): zoomed until their extent fills
 * the part of the stage `inset` leaves, keeping `room` pixels free at each edge, between the
 * bounds' least zoom and `maxZoom`, and panned so their middle sits in that part's middle as far as
 * the pan allows.
 */
export function frameCircles(
  circles: readonly LayoutCircle[],
  fit: LayoutFit,
  bounds: CameraBounds,
  room: number,
  maxZoom: number,
  inset: ViewInset = NO_INSET,
): GraphCamera {
  const stage = bounds.stage;
  if (circles.length === 0 || !(stage.width > 0) || !(stage.height > 0)) {
    return RESTING_CAMERA;
  }
  const lowest = placeOnStage(
    {
      x: Math.min(...circles.map((circle) => circle.x - circle.radius)),
      y: Math.min(...circles.map((circle) => circle.y - circle.radius)),
    },
    fit,
    RESTING_CAMERA,
    stage,
  );
  const highest = placeOnStage(
    {
      x: Math.max(...circles.map((circle) => circle.x + circle.radius)),
      y: Math.max(...circles.map((circle) => circle.y + circle.radius)),
    },
    fit,
    RESTING_CAMERA,
    stage,
  );
  const viewWidth = stage.width - inset.left - inset.right;
  const viewHeight = stage.height - inset.top - inset.bottom;
  const zoom = clamp(
    Math.min(
      (viewWidth - 2 * room) / Math.max(highest.x - lowest.x, 1),
      (viewHeight - 2 * room) / Math.max(highest.y - lowest.y, 1),
    ),
    bounds.minZoom,
    maxZoom,
  );
  return centreCamera(
    { x: (lowest.x + highest.x) / 2, y: (lowest.y + highest.y) / 2 },
    findViewMiddle(stage, inset),
    zoom,
    bounds,
  );
}

export function isRestingCamera(camera: GraphCamera): boolean {
  return camera.zoom === 1 && camera.panX === 0 && camera.panY === 0;
}

function keepInView(camera: GraphCamera, bounds: CameraBounds): GraphCamera {
  const { stage, content } = bounds;
  return {
    zoom: camera.zoom,
    panX: keepAxisInView(camera.panX, camera.zoom, stage.width, content.left, content.right),
    panY: keepAxisInView(camera.panY, camera.zoom, stage.height, content.top, content.bottom),
  };
}

function keepAxisInView(
  pan: number,
  zoom: number,
  length: number,
  low: number,
  high: number,
): number {
  const centre = length / 2;
  const kept = Math.min(length * KEPT_SHARE, ((high - low) * zoom) / 2);
  const minPan = kept - centre - (high - centre) * zoom;
  const maxPan = length - kept - centre - (low - centre) * zoom;
  if (!(minPan <= maxPan)) {
    return (minPan + maxPan) / 2 || 0;
  }
  return clamp(pan, minPan, maxPan) || 0;
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}
