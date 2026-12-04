import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import type { Thresholds } from '../../models/site-data.models';
import { MotionPreference } from '../../motion/motion-preference.service';
import { ScoreMeter } from './score-meter';

function render(thresholds: Thresholds | null): HTMLElement {
  const fixture = TestBed.createComponent(ScoreMeter);
  fixture.componentRef.setInput('score', 0.82);
  fixture.componentRef.setInput('level', 'high');
  fixture.componentRef.setInput('thresholds', thresholds);
  fixture.detectChanges();
  return fixture.nativeElement as HTMLElement;
}

describe('ScoreMeter', () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [{ provide: MotionPreference, useValue: { isReduced: signal(true) } }],
    });
  });

  it('shows the score as a meter that reads as a suspected level', () => {
    const element = render({ high: 0.8, medium: 0.5 });
    expect(element.querySelector('.score')?.textContent).toBe('0.82');
    const meter = element.querySelector('[role="meter"]');
    expect(meter?.getAttribute('aria-label')).toBe('Score');
    expect(meter?.getAttribute('aria-valuenow')).toBe('0.82');
    expect(meter?.getAttribute('aria-valuetext')).toBe('0.82, suspected high risk');
    expect(element.querySelector<HTMLElement>('.fill')?.style.width).toBe('82%');
    expect(element.querySelector('[data-testid="risk-badge"]')?.getAttribute('data-level')).toBe(
      'high',
    );
  });

  it("marks the model's cut-offs only when it has them", () => {
    const withCutOffs = render({ high: 0.8, medium: 0.5 });
    expect(
      [...withCutOffs.querySelectorAll('.threshold-label')].map((label) => label.textContent),
    ).toEqual(['Medium 0.50', 'High 0.80']);
    const withoutCutOffs = render(null);
    expect(withoutCutOffs.querySelectorAll('.threshold, .threshold-label')).toHaveLength(0);
  });
});
