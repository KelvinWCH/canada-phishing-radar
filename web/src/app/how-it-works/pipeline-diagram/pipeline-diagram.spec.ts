import { TestBed } from '@angular/core/testing';
import type { ComponentFixture } from '@angular/core/testing';
import { MotionPreference } from '../../shared/motion/motion-preference.service';
import { PIPELINE_NODES, WIDE_LAYOUT } from '../constants/pipeline-diagram.constants';
import type { PipelineNodeId, PipelineStepIndex } from '../models/pipeline-diagram.models';
import { PipelineDiagram } from './pipeline-diagram';

const VERBS = ['Watch', 'Spot', 'Score', 'Check', 'Publish'];

const CAPTIONS = {
  ...Object.fromEntries(PIPELINE_NODES.map((node) => [node.id, null])),
  score: '3 high in 24 h',
} as Record<PipelineNodeId, string | null>;

async function render(step: PipelineStepIndex): Promise<ComponentFixture<PipelineDiagram>> {
  TestBed.configureTestingModule({
    providers: [{ provide: MotionPreference, useValue: { isReduced: () => true } }],
  });
  const fixture = TestBed.createComponent(PipelineDiagram);
  fixture.componentRef.setInput('layout', WIDE_LAYOUT);
  fixture.componentRef.setInput('step', step);
  fixture.componentRef.setInput('captions', CAPTIONS);
  fixture.componentRef.setInput('verbs', VERBS);
  await fixture.whenStable();
  return fixture;
}

describe('PipelineDiagram', () => {
  it('draws every box, the step’s own standing out, and lights the path to it', async () => {
    const fixture = await render(2);
    const element = fixture.nativeElement as HTMLElement;

    expect(element.getAttribute('data-layout')).toBe('wide');
    expect(element.querySelectorAll('[data-testid="pipeline-node"]')).toHaveLength(14);
    expect(element.querySelector('[data-state="current"]')?.getAttribute('data-node')).toBe(
      'score',
    );
    expect(element.querySelectorAll('[data-state="passed"]')).toHaveLength(4);
    expect(element.querySelectorAll('[data-testid="pipeline-lit-edge"]')).toHaveLength(4);
    expect(element.querySelectorAll('[data-testid="pipeline-lit-edge"].is-new')).toHaveLength(1);
    expect(element.querySelectorAll('path.edge:not(.is-lit)')).toHaveLength(17);
    expect(element.querySelector('.caption[data-node="score"]')?.textContent).toBe(
      '3 high in 24 h',
    );
    const score = element.querySelector('[data-node="score"]');
    expect(score?.textContent.replace(/\s+/g, ' ').trim()).toBe('Name score boosted trees');
    expect(score?.getAttribute('aria-label')).toBe(
      'Name score boosted trees 3 high in 24 h, Step 3, Score',
    );
  });

  it('says what a focused box does and what it joins, and Escape closes it', async () => {
    const fixture = await render(0);
    const element = fixture.nativeElement as HTMLElement;
    const sandbox = element.querySelector<HTMLButtonElement>('[data-node="sandbox"]');

    sandbox?.dispatchEvent(new FocusEvent('focus'));
    await fixture.whenStable();
    const tip = element.querySelector('[data-testid="pipeline-tip"]');
    expect(tip?.textContent).toContain('Step 4, Check');
    expect(tip?.textContent).toContain('Nothing is typed in.');
    expect(tip?.textContent).toContain('From');
    expect(tip?.textContent).toContain('Capture queue');
    expect(tip?.textContent).toContain('Playwright');
    expect(tip?.textContent).toContain('Click to open step 4');
    expect(sandbox?.getAttribute('aria-describedby')).toBe(tip?.id);
    expect(element.classList).toContain('is-tracing');
    expect(element.querySelectorAll('.edge-group.is-linked')).toHaveLength(3);
    expect(
      [...element.querySelectorAll('.node.is-near')].map((node) => node.getAttribute('data-node')),
    ).toEqual(['queue', 'sandbox', 'brand_match', 'details']);

    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await fixture.whenStable();
    expect(element.querySelector('[data-testid="pipeline-tip"]')).toBeNull();
  });

  it('asks for a box’s step when the box is chosen', async () => {
    const fixture = await render(0);
    const picked: PipelineStepIndex[] = [];
    fixture.componentInstance.picked.subscribe((step) => picked.push(step));

    (fixture.nativeElement as HTMLElement)
      .querySelector<HTMLButtonElement>('[data-node="campaigns"]')
      ?.click();

    expect(picked).toEqual([3]);
  });
});
