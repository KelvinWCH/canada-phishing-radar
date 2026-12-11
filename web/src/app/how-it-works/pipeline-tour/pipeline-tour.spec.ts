import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { MotionPreference } from '../../shared/motion/motion-preference.service';
import { buildAssessment, buildCandidateRecord } from '../../shared/testing/candidate-records';
import { buildModelFile, buildOverviewFile } from '../../shared/testing/model-page-files';
import { buildHowItWorksView } from '../how-it-works-view';
import type { HowItWorksView } from '../models/how-it-works-view.models';
import { PipelineTour } from './pipeline-tour';

function buildView(): HowItWorksView {
  return buildHowItWorksView({
    overview: buildOverviewFile(),
    candidates: {
      generated_at: '2026-12-09T05:00:00Z',
      candidates: [
        buildCandidateRecord({
          candidate_id: 'aaaaaaaaaaa1',
          assessment: buildAssessment('phishing_signs'),
        }),
      ],
    },
    brands: null,
    pipelineHealth: null,
    model: buildModelFile(),
    reviews: null,
  });
}

interface Rendered {
  readonly element: HTMLElement;
  readonly settle: () => Promise<void>;
}

async function render(view: HowItWorksView, hasExample = true): Promise<Rendered> {
  TestBed.configureTestingModule({
    providers: [
      provideRouter([]),
      { provide: MotionPreference, useValue: { isReduced: () => true } },
    ],
  });
  const fixture = TestBed.createComponent(PipelineTour);
  fixture.componentRef.setInput('steps', view.steps);
  fixture.componentRef.setInput('captions', view.captions);
  fixture.componentRef.setInput('example', hasExample ? view.example : null);
  await fixture.whenStable();
  return {
    element: fixture.nativeElement as HTMLElement,
    settle: async () => {
      await fixture.whenStable();
    },
  };
}

function stepText(element: HTMLElement): string | undefined {
  return element.querySelector('[data-testid="tour-step"]')?.textContent;
}

function tabs(element: HTMLElement): HTMLButtonElement[] {
  return [...element.querySelectorAll<HTMLButtonElement>('[data-testid="tour-tab"]')];
}

describe('PipelineTour', () => {
  it('opens on the first step, read top to bottom when there is no room measured', async () => {
    const { element } = await render(buildView());

    expect(stepText(element)).toBe('Step 1 of 5');
    expect(tabs(element)[0]?.getAttribute('aria-selected')).toBe('true');
    expect(tabs(element)[1]?.getAttribute('tabindex')).toBe('-1');
    expect(
      element.querySelector('[data-testid="pipeline-diagram"]')?.getAttribute('data-layout'),
    ).toBe('tall');
    expect(element.querySelector('.step-title')?.textContent).toBe('1. Watch');
    expect(element.querySelector<HTMLButtonElement>('[data-testid="tour-back"]')?.disabled).toBe(
      true,
    );
  });

  it('moves with Next and Back, and starts again from the last step', async () => {
    const { element, settle } = await render(buildView());
    const next = element.querySelector<HTMLButtonElement>('[data-testid="tour-next"]');
    const back = element.querySelector<HTMLButtonElement>('[data-testid="tour-back"]');

    next?.click();
    await settle();
    expect(stepText(element)).toBe('Step 2 of 5');
    back?.click();
    await settle();
    expect(stepText(element)).toBe('Step 1 of 5');
    for (let index = 0; index < 4; index += 1) {
      next?.click();
      await settle();
    }
    expect(stepText(element)).toBe('Step 5 of 5');
    expect(next?.textContent).toContain('Start again');
    next?.click();
    await settle();
    expect(stepText(element)).toBe('Step 1 of 5');
  });

  it('moves with the arrow keys, Home and End on the tabs', async () => {
    const { element, settle } = await render(buildView());
    const press = async (key: string): Promise<void> => {
      element
        .querySelector('[aria-selected="true"]')
        ?.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }));
      await settle();
    };

    await press('ArrowRight');
    expect(stepText(element)).toBe('Step 2 of 5');
    await press('End');
    expect(stepText(element)).toBe('Step 5 of 5');
    await press('ArrowRight');
    expect(stepText(element)).toBe('Step 1 of 5');
    await press('ArrowLeft');
    expect(stepText(element)).toBe('Step 5 of 5');
    await press('Home');
    expect(stepText(element)).toBe('Step 1 of 5');
  });

  it('opens a box’s step when the box is chosen', async () => {
    const { element, settle } = await render(buildView());

    element.querySelector<HTMLButtonElement>('[data-node="second_look"]')?.click();
    await settle();

    expect(stepText(element)).toBe('Step 4 of 5');
    expect(element.querySelector('.step-title')?.textContent).toBe('4. Check');
  });

  it('follows the example name, linked by id', async () => {
    const { element } = await render(buildView());

    expect(
      element.querySelector('[data-testid="tour-example"] .part-title')?.textContent,
    ).toContain('What happened to');
    expect(element.querySelector('[data-testid="tour-fact"] dt')?.textContent).toBe('First seen');
    expect(element.querySelector('[data-testid="tour-example-link"]')?.getAttribute('href')).toBe(
      '/candidates/aaaaaaaaaaa1',
    );
    expect(element.querySelector('[data-testid="tour-count"]')?.textContent.trim()).toBe('1.4M');
  });

  it('says when there is no name to follow', async () => {
    const { element } = await render(buildView(), false);

    expect(element.querySelector('[data-testid="tour-example"]')?.textContent).toContain(
      'No suspected name to follow yet.',
    );
  });
});
