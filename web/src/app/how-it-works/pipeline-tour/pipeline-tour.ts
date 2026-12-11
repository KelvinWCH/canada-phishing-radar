import {
  ChangeDetectionStrategy,
  Component,
  afterRenderEffect,
  computed,
  effect,
  inject,
  input,
  signal,
  untracked,
  viewChild,
  viewChildren,
} from '@angular/core';
import type { ElementRef } from '@angular/core';
import { RouterLink } from '@angular/router';
import { fadeIn } from '../../shared/motion/fade-in';
import { MotionPreference } from '../../shared/motion/motion-preference.service';
import { AssessmentBadge } from '../../shared/components/assessment-badge/assessment-badge';
import { RiskBadge } from '../../shared/components/risk-badge/risk-badge';
import { SuspectedText } from '../../shared/components/suspected-text/suspected-text';
import { PipelineDiagram } from '../pipeline-diagram/pipeline-diagram';
import {
  chooseLayout,
  findKeyedStep,
  findTallPan,
  fitScale,
  toStepIndex,
} from '../pipeline-diagram-view';
import type { TourExample, TourStep } from '../models/how-it-works-view.models';
import type { PipelineNodeId, PipelineStepIndex } from '../models/pipeline-diagram.models';
import { STEP_COUNT, TALL_WINDOW_HEIGHT_PX } from '../constants/pipeline-diagram.constants';

let nextTourNumber = 0;

/**
 * The pipeline in five steps, Watch to Publish, one at a time: a tab for each step, the diagram
 * with the step's boxes standing out and the path to them lit, what the step does inside, what
 * happened there to one real suspected name, and the step's counts with the time they cover.
 */
@Component({
  selector: 'app-pipeline-tour',
  imports: [AssessmentBadge, PipelineDiagram, RiskBadge, RouterLink, SuspectedText],
  host: {
    'data-testid': 'pipeline-tour',
    '[class.is-wide]': 'isWide()',
    '[class.is-still]': 'motion.isReduced()',
    '[attr.data-step]': 'step()',
  },
  templateUrl: './pipeline-tour.html',
  styleUrl: './pipeline-tour.scss',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class PipelineTour {
  readonly steps = input.required<readonly TourStep[]>();
  readonly captions = input.required<Readonly<Record<PipelineNodeId, string | null>>>();
  readonly example = input<TourExample | null>(null);

  private readonly number = nextTourNumber++;
  protected readonly idPrefix = `pipeline-tour-${this.number.toString()}`;

  protected readonly step = signal<PipelineStepIndex>(0);
  protected readonly motion = inject(MotionPreference);
  private readonly detail = viewChild<ElementRef<HTMLElement>>('detail');
  private readonly stepCard = viewChild<ElementRef<HTMLElement>>('stepCard');
  private fadedStep: PipelineStepIndex | null = null;

  protected readonly indicatorTransform = computed(
    () => `translateX(${(this.step() * 100).toString()}%)`,
  );
  private readonly frameWidth = signal(0);
  private readonly frame = viewChild.required<ElementRef<HTMLElement>>('frame');
  private readonly tabs = viewChildren<ElementRef<HTMLButtonElement>>('tab');

  protected readonly verbs = computed(() => this.steps().map((step) => step.verb));
  protected readonly current = computed(() => this.steps()[this.step()] ?? null);
  protected readonly layout = computed(() => chooseLayout(this.frameWidth()));
  protected readonly isWide = computed(() => this.layout().id === 'wide');
  protected readonly scale = computed(() => fitScale(this.layout(), this.frameWidth()));
  protected readonly windowHeight = computed(() =>
    this.isWide() ? null : Math.min(TALL_WINDOW_HEIGHT_PX, this.layout().height),
  );
  protected readonly panY = computed(() => {
    const height = this.windowHeight();
    return height === null ? 0 : findTallPan(this.layout(), this.step(), height);
  });

  protected readonly isFirst = computed(() => this.step() === 0);
  protected readonly isLast = computed(() => this.step() === STEP_COUNT - 1);
  protected readonly nextVerb = computed(() => this.steps()[this.step() + 1]?.verb ?? null);
  protected readonly stepText = computed(
    () => `Step ${(this.step() + 1).toString()} of ${STEP_COUNT.toString()}`,
  );

  constructor() {
    effect((onCleanup) => {
      const element = this.frame().nativeElement;
      const view = element.ownerDocument.defaultView;
      const measure = (): void => {
        this.frameWidth.set(element.clientWidth);
      };
      measure();
      if (!view || !('ResizeObserver' in view)) {
        return;
      }
      const observer = new view.ResizeObserver(measure);
      observer.observe(element);
      onCleanup(() => {
        observer.disconnect();
      });
    });

    afterRenderEffect(() => {
      const step = this.step();
      const previous = this.fadedStep;
      this.fadedStep = step;
      if (previous === null || previous === step || untracked(() => this.motion.isReduced())) {
        return;
      }
      untracked(() => {
        fadeIn(this.detail()?.nativeElement);
        fadeIn(this.stepCard()?.nativeElement);
      });
    });
  }

  protected tabId(index: number): string {
    return `${this.idPrefix}-tab-${index.toString()}`;
  }

  protected select(index: number): void {
    this.step.set(toStepIndex(index));
  }

  protected back(): void {
    this.select(this.step() - 1);
  }

  protected next(): void {
    this.select(this.isLast() ? 0 : this.step() + 1);
  }

  protected onTabKey(event: KeyboardEvent): void {
    const target = findKeyedStep(event.key, this.step());
    if (target === null) {
      return;
    }
    event.preventDefault();
    this.select(target);
    this.tabs()[target]?.nativeElement.focus();
  }
}
