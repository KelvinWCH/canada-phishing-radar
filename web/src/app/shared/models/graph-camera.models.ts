/** Where the network's layout lands on the stage. */

export interface StageSize {
  readonly width: number;
  readonly height: number;
}

export interface StagePoint {
  readonly x: number;
  readonly y: number;
}

/** A node's centre and radius, in pixels. */
export interface LayoutCircle extends StagePoint {
  readonly radius: number;
}

/** A layout point p lands at `to + (p - from) * scale`, before the camera applies. */
export interface LayoutFit {
  readonly scale: number;
  readonly from: StagePoint;
  readonly to: StagePoint;
}

/** The reader's zoom (1 shows the whole network) and pan, in stage pixels. */
export interface GraphCamera {
  readonly zoom: number;
  readonly panX: number;
  readonly panY: number;
}

/** A box on the stage, in pixels. */
export interface StageBox {
  readonly left: number;
  readonly top: number;
  readonly right: number;
  readonly bottom: number;
}

/**
 * What limits the camera: the stage, where the network lies on it at rest (a pan always keeps part
 * of it in view), and how far the reader may zoom out and in.
 */
export interface CameraBounds {
  readonly stage: StageSize;
  readonly content: StageBox;
  readonly minZoom: number;
  readonly maxZoom: number;
}

/**
 * How much of each edge of the stage something else covers, in pixels, such as the map's floating
 * panel: the network is fitted, framed and centred in the rest, so nothing hides under it.
 */
export interface ViewInset {
  readonly top: number;
  readonly right: number;
  readonly bottom: number;
  readonly left: number;
}
