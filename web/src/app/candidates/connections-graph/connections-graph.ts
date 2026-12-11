import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  computed,
  effect,
  inject,
  input,
  linkedSignal,
  signal,
  viewChild,
} from '@angular/core';
import type { ElementRef } from '@angular/core';
import { RouterLink } from '@angular/router';
import { RiskBadge } from '../../shared/components/risk-badge/risk-badge';
import { SuspectedText } from '../../shared/components/suspected-text/suspected-text';
import { MotionPreference } from '../../shared/motion/motion-preference.service';
import { ConnectionsPhysics } from '../connections-physics';
import type {
  ConnectedName,
  ConnectionsGraphView,
  StagePosition,
} from '../models/connections-graph-view.models';

type FocusState = 'focus' | 'lit' | 'dim' | null;

const HOVER_SLACK_PX = 10;
const DRAG_THRESHOLD_PX = 4;
const CENTER_LABEL_GAP = 7;
const LABEL_BELOW_DROP = 4;

/** Where everything is drawn this frame, in stage units. */
interface LiveLayout {
  readonly center: StagePosition;
  readonly hubs: readonly {
    readonly x: number;
    readonly y: number;
    readonly diamondPath: string;
    readonly labelLeftPercent: number;
    readonly labelTopPercent: number;
    readonly isLabelBelow: boolean;
  }[];
  readonly names: readonly StagePosition[];
  readonly spokePath: string;
  readonly crossTiePath: string;
  readonly centerLabelLeftPercent: number;
  readonly centerLabelTopPercent: number;
  readonly centerLabelSide: 'left' | 'right';
}

/** A press on a node that may yet become a drag. */
interface Press {
  readonly pointerId: number;
  readonly index: number;
  readonly clientX: number;
  readonly clientY: number;
  isDragging: boolean;
}

function round(value: number): number {
  return Math.round(value * 10) / 10;
}

function linePath(from: StagePosition, to: StagePosition): string {
  return `M${round(from.x).toString()} ${round(from.y).toString()}L${round(to.x).toString()} ${round(to.y).toString()}`;
}

function diamondPath(x: number, y: number, size: number): string {
  return `M${round(x).toString()} ${round(y - size).toString()}L${round(x + size).toString()} ${round(y).toString()}L${round(x).toString()} ${round(y + size).toString()}L${round(x - size).toString()} ${round(y).toString()}Z`;
}

/**
 * The other candidates that share this one's suspected campaign or a record with it, as a small
 * network round what they share: this candidate in the middle, a diamond for each thing shared and
 * the names that share it round it, as dots in their risk color that each open their own record (by
 * id).
 */
@Component({
  selector: 'app-connections-graph',
  imports: [RiskBadge, RouterLink, SuspectedText],
  host: { class: 'pr-card', 'data-testid': 'connections-graph' },
  templateUrl: './connections-graph.html',
  styleUrl: './connections-graph.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ConnectionsGraph {
  readonly view = input.required<ConnectionsGraphView>();

  private readonly motion = inject(MotionPreference);
  private readonly svg = viewChild<ElementRef<SVGSVGElement>>('svg');
  private readonly physics = computed(() => new ConnectionsPhysics(this.view()));
  private readonly frame = signal(0);
  private frameHandle: number | null = null;
  private frameView: Window | null = null;
  private press: Press | null = null;
  private isClickSuppressed = false;

  protected readonly isDragging = signal(false);
  protected readonly canDrag = computed(() => !this.motion.isReduced());

  protected readonly hoveredNameId = linkedSignal<string | null>(() => {
    this.view();
    return null;
  });
  protected readonly hoveredHubId = linkedSignal<string | null>(() => {
    this.view();
    return null;
  });

  protected readonly hoveredName = computed(() => {
    const id = this.hoveredNameId();
    return id === null ? null : (this.view().names.find((name) => name.candidateId === id) ?? null);
  });

  protected readonly hoveredHub = computed(() => {
    const id = this.hoveredHubId();
    return id === null ? null : (this.view().hubs.find((hub) => hub.id === id) ?? null);
  });

  protected readonly viewBox = computed(() => {
    const view = this.view();
    return `0 0 ${view.stageWidth.toString()} ${view.stageHeight.toString()}`;
  });

  protected readonly live = computed<LiveLayout>(() => {
    this.frame();
    const view = this.view();
    const physics = this.physics();
    const at = (index: number): StagePosition => ({
      x: Math.round(physics.x(index) * 100) / 100,
      y: Math.round(physics.y(index) * 100) / 100,
    });
    const center = at(0);
    const hubPoints = view.hubs.map((_, index) => at(physics.hubOffset + index));
    const names = view.names.map((_, index) => at(physics.nameOffset + index));
    const hubPointById = new Map(view.hubs.map((hub, index) => [hub.id, hubPoints[index]]));
    const crossTies: string[] = [];
    view.names.forEach((name, index) => {
      const point = names[index];
      for (const hubId of name.hubIds.slice(1)) {
        const hubPoint = hubPointById.get(hubId);
        if (point !== undefined && hubPoint !== undefined) {
          crossTies.push(linePath(point, hubPoint));
        }
      }
    });
    const { stageWidth: width, stageHeight: height } = view;
    const hubLean = view.hubs.reduce((sum, hub) => sum + hub.position.x - view.center.x, 0);
    const centerLabelSide = hubLean > 0 ? 'left' : 'right';
    const centerLabelReach = view.center.radius + CENTER_LABEL_GAP;
    return {
      center,
      hubs: view.hubs.map((hub, index) => {
        const point = hubPoints[index] ?? hub.position;
        const labelRise = hub.position.y - (hub.labelTopPercent / 100) * height;
        const drop = hub.position.y - view.center.y;
        const isLabelBelow =
          drop > LABEL_BELOW_DROP && drop > Math.abs(hub.position.x - view.center.x) / 2;
        return {
          x: point.x,
          y: point.y,
          diamondPath: diamondPath(point.x, point.y, hub.halfSize),
          labelLeftPercent: round((point.x / width) * 100),
          labelTopPercent: round(
            ((isLabelBelow ? point.y + labelRise : point.y - labelRise) / height) * 100,
          ),
          isLabelBelow,
        };
      }),
      names,
      spokePath: hubPoints.map((point) => linePath(center, point)).join(''),
      crossTiePath: crossTies.join(''),
      centerLabelLeftPercent: round(
        ((center.x + (centerLabelSide === 'left' ? -centerLabelReach : centerLabelReach)) / width) *
          100,
      ),
      centerLabelTopPercent: round((center.y / height) * 100),
      centerLabelSide,
    };
  });

  protected readonly focusPath = computed(() => {
    const live = this.live();
    const view = this.view();
    const hubIndex = new Map(view.hubs.map((hub, index) => [hub.id, index]));
    const name = this.hoveredName();
    if (name !== null) {
      const index = view.names.indexOf(name);
      const point = live.names[index];
      if (point === undefined) {
        return '';
      }
      return name.hubIds
        .map((hubId) => live.hubs[hubIndex.get(hubId) ?? -1])
        .filter((hub) => hub !== undefined)
        .map((hub) => linePath(point, hub) + linePath(hub, live.center))
        .join('');
    }
    const hub = this.hoveredHub();
    const hubPoint = hub === null ? undefined : live.hubs[hubIndex.get(hub.id) ?? -1];
    return hubPoint === undefined ? '' : linePath(live.center, hubPoint);
  });

  constructor() {
    const destroyRef = inject(DestroyRef);
    destroyRef.onDestroy(() => {
      this.stopFrames();
    });

    effect((onCleanup) => {
      const element = this.svg()?.nativeElement;
      const physics = this.physics();
      const view = element?.ownerDocument.defaultView;
      if (!element || !view || this.motion.isReduced() || !('IntersectionObserver' in view)) {
        return;
      }
      const observer = new view.IntersectionObserver((entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          observer.disconnect();
          physics.bloom();
          this.frame.update((count) => count + 1);
          this.startFrames();
        }
      });
      observer.observe(element);
      const suppressClick = (event: MouseEvent): void => {
        if (this.isClickSuppressed) {
          this.isClickSuppressed = false;
          event.preventDefault();
          event.stopPropagation();
        }
      };
      element.addEventListener('click', suppressClick, true);
      onCleanup(() => {
        observer.disconnect();
        element.removeEventListener('click', suppressClick, true);
      });
    });
  }

  protected nameState(name: ConnectedName): FocusState {
    const hoveredName = this.hoveredName();
    if (hoveredName !== null) {
      return hoveredName.candidateId === name.candidateId ? 'focus' : 'dim';
    }
    const hub = this.hoveredHub();
    if (hub !== null) {
      return name.hubIds.includes(hub.id) ? 'lit' : 'dim';
    }
    return null;
  }

  protected hubState(hubId: string): FocusState {
    const hoveredName = this.hoveredName();
    if (hoveredName !== null) {
      return hoveredName.hubIds.includes(hubId) ? 'lit' : 'dim';
    }
    const hub = this.hoveredHub();
    if (hub !== null) {
      return hub.id === hubId ? 'focus' : 'dim';
    }
    return null;
  }

  protected hubLabels(name: ConnectedName): string {
    const labelById = new Map(this.view().hubs.map((hub) => [hub.id, hub.label]));
    return name.hubIds
      .map((hubId, index) => {
        const label = labelById.get(hubId) ?? '';
        return index === 0 ? label : label.toLowerCase();
      })
      .filter((label) => label !== '')
      .join(', ');
  }

  protected hoverName(id: string): void {
    this.hoveredHubId.set(null);
    this.hoveredNameId.set(id);
  }

  protected hoverHub(id: string | null): void {
    this.hoveredNameId.set(null);
    this.hoveredHubId.set(id);
  }

  protected onPointerDown(event: PointerEvent): void {
    if (event.button !== 0 || event.pointerType === 'touch' || !this.canDrag()) {
      return;
    }
    const index = this.nodeAt(event);
    if (index >= 0) {
      this.press = {
        pointerId: event.pointerId,
        index,
        clientX: event.clientX,
        clientY: event.clientY,
        isDragging: false,
      };
    }
  }

  protected onPointerMove(event: PointerEvent): void {
    const press = this.press;
    if (press !== null && press.pointerId === event.pointerId) {
      const moved = Math.hypot(event.clientX - press.clientX, event.clientY - press.clientY);
      if (!press.isDragging && moved >= DRAG_THRESHOLD_PX) {
        press.isDragging = true;
        this.isDragging.set(true);
        this.svg()?.nativeElement.setPointerCapture(event.pointerId);
      }
      if (press.isDragging) {
        const point = this.toStage(event);
        if (point !== null) {
          this.physics().drag(press.index, point);
          this.startFrames();
        }
        return;
      }
    }
    this.hoverAt(this.nodeAt(event));
  }

  protected onPointerUp(event: PointerEvent): void {
    const press = this.press;
    if (press?.pointerId !== event.pointerId) {
      return;
    }
    this.press = null;
    if (press.isDragging) {
      this.isClickSuppressed = true;
      this.isDragging.set(false);
      this.physics().release();
      this.startFrames();
      setTimeout(() => {
        this.isClickSuppressed = false;
      });
    }
  }

  protected onPointerLeave(): void {
    if (this.press === null) {
      this.hoveredNameId.set(null);
      this.hoveredHubId.set(null);
    }
  }

  private hoverAt(index: number): void {
    const physics = this.physics();
    const view = this.view();
    if (index >= physics.nameOffset) {
      const name = view.names[index - physics.nameOffset];
      if (name !== undefined && name.candidateId !== this.hoveredNameId()) {
        this.hoverName(name.candidateId);
      }
      return;
    }
    if (index >= physics.hubOffset) {
      const hub = view.hubs[index - physics.hubOffset];
      if (hub !== undefined && hub.id !== this.hoveredHubId()) {
        this.hoverHub(hub.id);
      }
      return;
    }
    if (this.hoveredNameId() !== null || this.hoveredHubId() !== null) {
      this.hoverHub(null);
    }
  }

  private nodeAt(event: PointerEvent): number {
    const point = this.toStage(event);
    const svg = this.svg()?.nativeElement;
    if (point === null || svg === undefined) {
      return -1;
    }
    const slack = (HOVER_SLACK_PX * this.view().stageWidth) / svg.getBoundingClientRect().width;
    return this.physics().nodeAt(point, slack);
  }

  private toStage(event: PointerEvent): StagePosition | null {
    const svg = this.svg()?.nativeElement;
    const box = svg?.getBoundingClientRect();
    if (box === undefined || box.width === 0 || box.height === 0) {
      return null;
    }
    const view = this.view();
    return {
      x: ((event.clientX - box.left) / box.width) * view.stageWidth,
      y: ((event.clientY - box.top) / box.height) * view.stageHeight,
    };
  }

  private startFrames(): void {
    const view = this.svg()?.nativeElement.ownerDocument.defaultView;
    if (this.frameHandle !== null || !view) {
      return;
    }
    this.frameView = view;
    const tick = (): void => {
      this.frameHandle = null;
      const isMoving = this.physics().step();
      this.frame.update((count) => count + 1);
      if (isMoving) {
        this.frameHandle = view.requestAnimationFrame(tick);
      }
    };
    this.frameHandle = view.requestAnimationFrame(tick);
  }

  private stopFrames(): void {
    if (this.frameHandle !== null) {
      this.frameView?.cancelAnimationFrame(this.frameHandle);
      this.frameHandle = null;
    }
  }
}
