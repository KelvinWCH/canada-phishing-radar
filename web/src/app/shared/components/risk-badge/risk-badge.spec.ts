import { TestBed } from '@angular/core/testing';
import type { RiskLevel } from '../../models/site-data.models';
import { RiskBadge } from './risk-badge';

function render(
  level: RiskLevel,
  options: { readonly isSuspected?: boolean; readonly isGlyphOnly?: boolean } = {},
): HTMLElement | null {
  const fixture = TestBed.createComponent(RiskBadge);
  fixture.componentRef.setInput('level', level);
  fixture.componentRef.setInput('isSuspected', options.isSuspected ?? true);
  fixture.componentRef.setInput('isGlyphOnly', options.isGlyphOnly ?? false);
  fixture.detectChanges();
  return (fixture.nativeElement as HTMLElement).querySelector('[data-testid="risk-badge"]');
}

describe('RiskBadge', () => {
  it('shows a suspected label and its own bar count for every level, never color alone', () => {
    const shown = (['high', 'medium', 'low'] as const).map((level) => {
      const badge = render(level);
      return [
        badge?.getAttribute('data-level'),
        badge?.querySelector('.label')?.textContent,
        badge?.getAttribute('title'),
        badge?.querySelectorAll('rect.is-filled').length,
      ];
    });
    expect(shown).toEqual([
      ['high', 'High risk, suspected', 'Suspected · High risk', 3],
      ['medium', 'Medium risk, suspected', 'Suspected · Medium risk', 2],
      ['low', 'Low risk, suspected', 'Suspected · Low risk', 1],
    ]);
  });

  it("calls a what-if level only the model's level, never suspected", () => {
    const badge = render('high', { isSuspected: false });
    expect(badge?.getAttribute('title')).toBe('Model’s level · High risk');
    expect(badge?.textContent).toContain('the model’s level only');
    expect(badge?.textContent.toLowerCase()).not.toContain('suspected');
    expect(badge?.textContent.toLowerCase()).not.toContain('confirmed');
  });

  it('keeps the label for screen readers when only the bars show', () => {
    const badge = render('medium', { isGlyphOnly: true });
    expect(badge?.classList).toContain('is-glyph-only');
    const label = badge?.querySelector('.label');
    expect(label?.classList).toContain('visually-hidden');
    expect(label?.textContent).toBe('Medium risk, suspected');
  });
});
