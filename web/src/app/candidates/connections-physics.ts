import type { ConnectionsGraphView, StagePosition } from './models/connections-graph-view.models';

type NodeKind = 'center' | 'hub' | 'name';

/** A spring between two nodes, by index, that rests at the length the layout gave it. */
interface Spring {
  readonly from: number;
  readonly to: number;
  readonly length: number;
  readonly strength: number;
}

const ANCHOR_STRENGTH: Readonly<Record<NodeKind, number>> = {
  center: 0.08,
  hub: 0.03,
  name: 0.014,
};
const MASS: Readonly<Record<NodeKind, number>> = { center: 6, hub: 3, name: 1 };
const HOME_SPRING_STRENGTH = 0.06;
const CROSS_TIE_STRENGTH = 0.006;
const SPOKE_STRENGTH = 0.025;
const COLLISION_STRENGTH = 0.5;
const CLEAR_RADIUS_SCALE = 1.15;
const DAMPING = 0.8;
const REST_ENERGY = 0.0004;
const BLOOM_START_SHARE = 0.25;
const DRAG_MARGIN = 4;

/** Spring physics for the connections graph. */
export class ConnectionsPhysics {
  readonly count: number;
  readonly hubOffset = 1;
  readonly nameOffset: number;

  private readonly kinds: NodeKind[] = [];
  private readonly xs: Float64Array;
  private readonly ys: Float64Array;
  private readonly vxs: Float64Array;
  private readonly vys: Float64Array;
  private readonly restXs: Float64Array;
  private readonly restYs: Float64Array;
  private readonly radii: Float64Array;
  private readonly clearRadii: Float64Array;
  private readonly springs: Spring[] = [];
  private readonly width: number;
  private readonly height: number;
  private readonly cellSize: number;
  private pinned = -1;

  constructor(view: ConnectionsGraphView) {
    this.width = view.stageWidth;
    this.height = view.stageHeight;
    this.nameOffset = this.hubOffset + view.hubs.length;
    this.count = this.nameOffset + view.names.length;
    this.xs = new Float64Array(this.count);
    this.ys = new Float64Array(this.count);
    this.vxs = new Float64Array(this.count);
    this.vys = new Float64Array(this.count);
    this.restXs = new Float64Array(this.count);
    this.restYs = new Float64Array(this.count);
    this.radii = new Float64Array(this.count);
    this.clearRadii = new Float64Array(this.count);

    this.place(0, 'center', view.center, view.center.radius, view.center.radius);
    const hubIndexById = new Map<string, number>();
    view.hubs.forEach((hub, index) => {
      const at = this.hubOffset + index;
      hubIndexById.set(hub.id, at);
      this.place(at, 'hub', hub.position, hub.halfSize, hub.halfSize);
      this.tie(0, at, SPOKE_STRENGTH);
    });
    view.names.forEach((name, index) => {
      const at = this.nameOffset + index;
      this.place(at, 'name', name.position, name.radius, name.radius * CLEAR_RADIUS_SCALE);
      name.hubIds.forEach((hubId, order) => {
        const hubAt = hubIndexById.get(hubId);
        if (hubAt !== undefined) {
          this.tie(at, hubAt, order === 0 ? HOME_SPRING_STRENGTH : CROSS_TIE_STRENGTH);
        }
      });
    });
    let largest = 1;
    for (let index = this.nameOffset; index < this.count; index++) {
      largest = Math.max(largest, this.clearRadii[index] ?? 0);
    }
    this.cellSize = largest * 2;
  }

  x(index: number): number {
    return this.xs[index] ?? 0;
  }

  y(index: number): number {
    return this.ys[index] ?? 0;
  }

  bloom(): void {
    const centerX = this.restXs[0] ?? 0;
    const centerY = this.restYs[0] ?? 0;
    for (let index = 1; index < this.count; index++) {
      this.xs[index] = centerX + ((this.restXs[index] ?? 0) - centerX) * BLOOM_START_SHARE;
      this.ys[index] = centerY + ((this.restYs[index] ?? 0) - centerY) * BLOOM_START_SHARE;
      this.vxs[index] = 0;
      this.vys[index] = 0;
    }
  }

  nodeAt(point: StagePosition, slack: number): number {
    let best = -1;
    let bestGap = slack;
    for (let index = 0; index < this.count; index++) {
      const gap =
        Math.hypot((this.xs[index] ?? 0) - point.x, (this.ys[index] ?? 0) - point.y) -
        (this.radii[index] ?? 0);
      if (gap <= bestGap) {
        best = index;
        bestGap = gap;
      }
    }
    return best;
  }

  drag(index: number, point: StagePosition): void {
    this.pinned = index;
    this.xs[index] = Math.min(Math.max(point.x, DRAG_MARGIN), this.width - DRAG_MARGIN);
    this.ys[index] = Math.min(Math.max(point.y, DRAG_MARGIN), this.height - DRAG_MARGIN);
    this.vxs[index] = 0;
    this.vys[index] = 0;
  }

  release(): void {
    this.pinned = -1;
  }

  step(): boolean {
    for (let index = 0; index < this.count; index++) {
      const kind = this.kinds[index] ?? 'name';
      const strength = ANCHOR_STRENGTH[kind];
      this.push(index, (this.restXs[index] ?? 0) - (this.xs[index] ?? 0), strength);
      this.pushY(index, (this.restYs[index] ?? 0) - (this.ys[index] ?? 0), strength);
    }
    for (const spring of this.springs) {
      const dx = (this.xs[spring.to] ?? 0) - (this.xs[spring.from] ?? 0);
      const dy = (this.ys[spring.to] ?? 0) - (this.ys[spring.from] ?? 0);
      const distance = Math.hypot(dx, dy) || 0.001;
      const stretch = ((distance - spring.length) / distance) * spring.strength;
      this.push(spring.from, dx, stretch);
      this.pushY(spring.from, dy, stretch);
      this.push(spring.to, -dx, stretch);
      this.pushY(spring.to, -dy, stretch);
    }
    const startXs = this.xs.slice();
    const startYs = this.ys.slice();
    for (let index = 0; index < this.count; index++) {
      if (index !== this.pinned) {
        this.xs[index] = (this.xs[index] ?? 0) + (this.vxs[index] ?? 0) * DAMPING;
        this.ys[index] = (this.ys[index] ?? 0) + (this.vys[index] ?? 0) * DAMPING;
      }
    }
    this.collide();
    let energy = 0;
    for (let index = 0; index < this.count; index++) {
      const vx = index === this.pinned ? 0 : (this.xs[index] ?? 0) - (startXs[index] ?? 0);
      const vy = index === this.pinned ? 0 : (this.ys[index] ?? 0) - (startYs[index] ?? 0);
      this.vxs[index] = vx;
      this.vys[index] = vy;
      energy += vx * vx + vy * vy;
    }
    return this.pinned >= 0 || energy > REST_ENERGY * this.count;
  }

  private place(
    index: number,
    kind: NodeKind,
    position: StagePosition,
    radius: number,
    clearRadius: number,
  ): void {
    this.kinds[index] = kind;
    this.xs[index] = position.x;
    this.ys[index] = position.y;
    this.restXs[index] = position.x;
    this.restYs[index] = position.y;
    this.radii[index] = radius;
    this.clearRadii[index] = clearRadius;
  }

  private tie(from: number, to: number, strength: number): void {
    const length = Math.hypot(
      (this.restXs[to] ?? 0) - (this.restXs[from] ?? 0),
      (this.restYs[to] ?? 0) - (this.restYs[from] ?? 0),
    );
    this.springs.push({ from, to, length, strength });
  }

  private push(index: number, amount: number, strength: number): void {
    if (index !== this.pinned) {
      this.vxs[index] =
        (this.vxs[index] ?? 0) + (amount * strength) / MASS[this.kinds[index] ?? 'name'];
    }
  }

  private pushY(index: number, amount: number, strength: number): void {
    if (index !== this.pinned) {
      this.vys[index] =
        (this.vys[index] ?? 0) + (amount * strength) / MASS[this.kinds[index] ?? 'name'];
    }
  }

  private collide(): void {
    const cells = new Map<number, number[]>();
    const keyOf = (column: number, row: number): number => (column + 512) * 4096 + (row + 512);
    for (let index = this.nameOffset; index < this.count; index++) {
      const key = keyOf(
        Math.floor((this.xs[index] ?? 0) / this.cellSize),
        Math.floor((this.ys[index] ?? 0) / this.cellSize),
      );
      const cell = cells.get(key);
      if (cell === undefined) {
        cells.set(key, [index]);
      } else {
        cell.push(index);
      }
    }
    for (let index = this.nameOffset; index < this.count; index++) {
      const column = Math.floor((this.xs[index] ?? 0) / this.cellSize);
      const row = Math.floor((this.ys[index] ?? 0) / this.cellSize);
      for (let dc = -1; dc <= 1; dc++) {
        for (let dr = -1; dr <= 1; dr++) {
          for (const other of cells.get(keyOf(column + dc, row + dr)) ?? []) {
            if (other > index) {
              this.separate(index, other);
            }
          }
        }
      }
    }
  }

  private separate(first: number, second: number): void {
    const dx = (this.xs[second] ?? 0) - (this.xs[first] ?? 0);
    const dy = (this.ys[second] ?? 0) - (this.ys[first] ?? 0);
    const distance = Math.hypot(dx, dy);
    const room = (this.clearRadii[first] ?? 0) + (this.clearRadii[second] ?? 0);
    if (distance >= room) {
      return;
    }
    const [ux, uy] = distance > 0 ? [dx / distance, dy / distance] : [1, 0];
    const overlap = (room - distance) * COLLISION_STRENGTH;
    const firstShare = first === this.pinned ? 0 : 1;
    const secondShare = second === this.pinned ? 0 : 1;
    const total = firstShare + secondShare;
    if (total === 0) {
      return;
    }
    this.xs[first] = (this.xs[first] ?? 0) - (ux * overlap * firstShare) / total;
    this.ys[first] = (this.ys[first] ?? 0) - (uy * overlap * firstShare) / total;
    this.xs[second] = (this.xs[second] ?? 0) + (ux * overlap * secondShare) / total;
    this.ys[second] = (this.ys[second] ?? 0) + (uy * overlap * secondShare) / total;
  }
}
