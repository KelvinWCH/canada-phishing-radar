/** Where the pointer was during a drag, and when (an event's time stamp, in milliseconds). */
export interface PointerSample {
  readonly x: number;
  readonly y: number;
  readonly time: number;
}

/** A speed in pixels a frame. */
export interface PanVelocity {
  readonly x: number;
  readonly y: number;
}
