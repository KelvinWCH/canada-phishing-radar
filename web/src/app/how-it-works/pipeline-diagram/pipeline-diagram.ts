import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  computed,
  inject,
  input,
  output,
  signal,
} from '@angular/core';
import { MotionPreference } from '../../shared/motion/motion-preference.service';
import {
  arrowHeadPath,
  drawNodes,
  findLitEdges,
  findNeighbourhood,
  placeTip,
  roundElbowPath,
  touchesNode,
} from '../pipeline-diagram-view';
import type {
  DiagramLayout,
  DiagramTip,
  DrawnNode,
  PipelineNodeId,
  PipelineStepIndex,
} from '../models/pipeline-diagram.models';
import { PIPELINE_EDGES, PIPELINE_NODES } from '../constants/pipeline-diagram.constants';

let nextDiagramNumber = 0;

const TIP_CLOSE_DELAY_MILLISECONDS = 200;

/**
 * The pipeline as boxes joined by right-angled connectors, in the five steps' bands: wide, read
 * left to right, or tall, read top to bottom, where a window shows the reader's step.
 */
@Component({
  selector: 'app-pipeline-diagram',
  host: {
    'data-testid': 'pipeline-diagram',
    '[attr.data-layout]': 'layout().id',
    '[class.is-still]': 'motion.isReduced()',
    '[class.is-tracing]': 'tipNodeId() !== null',
    '(document:keydown.escape)': 'hideTip()',
  },
  templateUrl: './pipeline-diagram.html',
  styleUrl: './pipeline-diagram.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class PipelineDiagram {
  readonly layout = input.required<DiagramLayout>();
  readonly step = input.required<PipelineStepIndex>();
  readonly captions = input.required<Readonly<Record<PipelineNodeId, string | null>>>();
  readonly verbs = input.required<readonly string[]>();
  readonly scale = input(1);
  readonly panY = input(0);
  readonly windowHeight = input<number | null>(null);

  readonly picked = output<PipelineStepIndex>();

  protected readonly motion = inject(MotionPreference);
  private readonly number = nextDiagramNumber++;
  protected readonly tipId = `pipeline-tip-${this.number.toString()}`;

  private readonly tipNode = signal<PipelineNodeId | null>(null);
  private closeTimer: ReturnType<typeof setTimeout> | null = null;

  protected readonly isTall = computed(() => this.layout().id === 'tall');
  protected readonly shownHeight = computed(() => this.windowHeight() ?? this.layout().height);

  protected readonly stageTransform = computed(
    () => `scale(${this.scale().toString()}) translateY(${(-this.panY()).toString()}px)`,
  );

  protected readonly nodes = computed((): readonly DrawnNode[] =>
    drawNodes({
      layout: this.layout(),
      step: this.step(),
      captions: this.captions(),
      verbs: this.verbs(),
    }),
  );

  protected readonly edges = computed(() =>
    Object.entries(this.layout().edges).map(([id, points]) => ({
      id,
      d: roundElbowPath(points),
      head: arrowHeadPath(points),
      isLinked: this.isLinked(id),
    })),
  );

  protected readonly litEdges = computed(() => {
    const step = this.step();
    const edges = this.layout().edges;
    return findLitEdges(step).map((edge) => ({
      key: edge.isNew ? `${step.toString()}:${edge.edgeId}` : edge.edgeId,
      d: roundElbowPath(edges[edge.edgeId] ?? []),
      head: arrowHeadPath(edges[edge.edgeId] ?? []),
      isLinked: this.isLinked(edge.edgeId),
      isNew: edge.isNew,
      delaySeconds: edge.delaySeconds,
    }));
  });

  protected readonly bands = computed(() => {
    const layout = this.layout();
    return layout.bands.map((band, index) => ({
      index,
      label: `${(index + 1).toString()} · ${this.verbs()[index] ?? ''}`,
      left: layout.id === 'wide' ? band.start : 0,
      top: layout.id === 'wide' ? 0 : band.start,
      width: layout.id === 'wide' ? band.size : layout.width,
      height: layout.id === 'wide' ? layout.height : band.size,
    }));
  });

  protected readonly tip = computed((): DiagramTip | null => {
    const id = this.tipNode();
    const spec = PIPELINE_NODES.find((node) => node.id === id);
    if (spec === undefined) {
      return null;
    }
    return placeTip({
      spec,
      placement: this.layout().nodes[spec.id],
      layout: this.layout(),
      scale: this.scale(),
      panY: this.panY(),
      windowHeight: this.shownHeight(),
      verbs: this.verbs(),
      caption: this.captions()[spec.id],
      step: this.step(),
    });
  });

  protected readonly shownTips = computed(() => {
    const tip = this.tip();
    return tip === null ? [] : [tip];
  });

  protected readonly tipNodeId = this.tipNode.asReadonly();

  protected readonly neighbourhood = computed(() => {
    const id = this.tipNode();
    return id === null ? null : findNeighbourhood(id);
  });

  constructor() {
    inject(DestroyRef).onDestroy(() => {
      this.cancelClose();
    });
  }

  protected tipTransform(tip: DiagramTip): string {
    const lift = tip.isAbove ? ' translateY(-100%)' : '';
    return `translate(${tip.x.toString()}px, ${tip.y.toString()}px)${lift}`;
  }

  protected showTip(id: PipelineNodeId): void {
    this.cancelClose();
    this.tipNode.set(id);
  }

  protected keepTip(): void {
    this.cancelClose();
  }

  protected hideTipSoon(): void {
    this.cancelClose();
    this.closeTimer = setTimeout(() => {
      this.closeTimer = null;
      this.tipNode.set(null);
    }, TIP_CLOSE_DELAY_MILLISECONDS);
  }

  protected hideTip(): void {
    this.cancelClose();
    this.tipNode.set(null);
  }

  protected pick(node: DrawnNode): void {
    this.picked.emit(node.step);
  }

  private isLinked(edgeId: string): boolean {
    const id = this.tipNode();
    return id !== null && touchesNode(PIPELINE_EDGES[edgeId], id);
  }

  private cancelClose(): void {
    if (this.closeTimer !== null) {
      clearTimeout(this.closeTimer);
      this.closeTimer = null;
    }
  }
}
