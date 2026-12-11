import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { MotionPreference } from '../../motion/motion-preference.service';
import { ReasonBars } from './reason-bars';

describe('ReasonBars', () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [{ provide: MotionPreference, useValue: { isReduced: signal(true) } }],
    });
  });

  it('shows each reason as text, with which way it pushes the risk and by how much', () => {
    const fixture = TestBed.createComponent(ReasonBars);
    fixture.componentRef.setInput('reasons', [
      { feature: 'brand_similarity', label: 'Looks like PolarPay', contribution: 0.8 },
      { feature: 'top_level_domain', label: 'Common ending', contribution: -0.2 },
    ]);
    fixture.detectChanges();
    const element = fixture.nativeElement as HTMLElement;
    const rows = [...element.querySelectorAll('[data-testid="reason-bars"] li')];
    expect(
      rows.map((row) => [
        row.querySelector('.label')?.textContent,
        row.querySelector('.value')?.textContent.trim(),
      ]),
    ).toEqual([
      ['Looks like PolarPay', '+0.80 raises risk'],
      ['Common ending', '−0.20 lowers risk'],
    ]);
    const bars = rows.map((row) => row.querySelector<HTMLElement>('.bar'));
    expect(bars[0]?.classList).toContain('raises');
    expect(bars[0]?.style.width).toBe('50%');
    expect(bars[1]?.classList).toContain('lowers');
    expect(bars[1]?.style.width).toBe('12.5%');
    expect(rows[0]?.querySelector('.bar-area')?.getAttribute('aria-hidden')).toBe('true');
  });

  it('keeps its colour key out of the accessible text', () => {
    const fixture = TestBed.createComponent(ReasonBars);
    fixture.componentRef.setInput('reasons', []);
    fixture.detectChanges();
    const element = fixture.nativeElement as HTMLElement;
    expect(element.querySelector('.legend')?.getAttribute('aria-hidden')).toBe('true');
    expect(element.querySelectorAll('[data-testid="reason-bars"] li')).toHaveLength(0);
  });
});
