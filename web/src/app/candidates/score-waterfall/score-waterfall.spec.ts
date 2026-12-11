import type { ComponentFixture } from '@angular/core/testing';
import { TestBed } from '@angular/core/testing';
import { MotionPreference } from '../../shared/motion/motion-preference.service';
import { buildScoreBreakdown } from '../../shared/testing/candidate-records';
import { ScoreWaterfall } from './score-waterfall';

function render(): ComponentFixture<ScoreWaterfall> {
  TestBed.configureTestingModule({
    providers: [{ provide: MotionPreference, useValue: { isReduced: () => true } }],
  });
  const fixture = TestBed.createComponent(ScoreWaterfall);
  fixture.componentRef.setInput('breakdown', buildScoreBreakdown());
  fixture.detectChanges();
  return fixture;
}

function stepsOf(element: HTMLElement): HTMLElement[] {
  return [...element.querySelectorAll<HTMLElement>('[data-testid="waterfall-step"]')];
}

describe('ScoreWaterfall', () => {
  it('walks from the starting point through each push and calibration to the score', () => {
    const element = render().nativeElement as HTMLElement;
    const steps = stepsOf(element);

    expect(steps.map((step) => step.querySelector('.label')?.textContent)).toEqual([
      'Starting point',
      'Contains PolarPay',
      '1 phishing word',
      'Brand beside a phishing word',
      'Ends in .example',
      '1 hyphen',
      '1 other feature',
      'Calibration',
      'Score',
    ]);
    expect(steps[0]?.querySelector('.value')?.textContent).toBe('0.14');
    expect(steps.at(-1)?.querySelector('.value')?.textContent).toBe('0.72');
    expect(steps[1]?.getAttribute('data-direction')).toBe('raises');
    expect(steps[4]?.getAttribute('data-direction')).toBe('lowers');
    expect(steps[1]?.querySelector('.value .visually-hidden')?.textContent).toMatch(
      /^: raises the score from 0\.14 to 0\.\d{2}$/,
    );
    expect(element.querySelector('.legend')?.textContent).toContain('Calibration');
  });

  it('switches to a table of every step with its change and the score after it', () => {
    const fixture = render();
    const element = fixture.nativeElement as HTMLElement;
    const toggle = element.querySelector<HTMLButtonElement>(
      '[data-testid="waterfall-view-toggle"]',
    );
    expect(toggle?.getAttribute('aria-label')).toBe('Show table');

    toggle?.click();
    fixture.detectChanges();

    expect(toggle?.getAttribute('aria-pressed')).toBe('true');
    expect(toggle?.getAttribute('aria-label')).toBe('Show chart');
    expect(element.querySelector('[data-testid="score-waterfall"]')).toBeNull();
    const table = element.querySelector('[data-testid="waterfall-table"]');
    expect([...(table?.querySelectorAll('th') ?? [])].map((cell) => cell.textContent)).toEqual([
      'Step',
      'Change',
      'Score after',
    ]);
    const lastRow = [...(table?.querySelectorAll('tbody tr') ?? [])].at(-1);
    expect([...(lastRow?.querySelectorAll('td') ?? [])].map((cell) => cell.textContent)).toEqual([
      'Score',
      '',
      '0.72',
    ]);
  });

  it('lights the feature a reader points at, so the name can light its part too', () => {
    const fixture = render();
    const element = fixture.nativeElement as HTMLElement;
    const brandStep = stepsOf(element).find(
      (step) => step.getAttribute('data-feature') === 'brand_similarity',
    );
    expect(brandStep?.getAttribute('tabindex')).toBe('0');

    brandStep?.dispatchEvent(new MouseEvent('mouseenter'));
    fixture.detectChanges();
    expect(fixture.componentInstance.activeFeature()).toBe('brand_similarity');
    expect(brandStep?.classList).toContain('is-active');

    brandStep?.dispatchEvent(new MouseEvent('mouseleave'));
    fixture.detectChanges();
    expect(fixture.componentInstance.activeFeature()).toBeNull();
    expect(brandStep?.classList).not.toContain('is-active');
  });
});
