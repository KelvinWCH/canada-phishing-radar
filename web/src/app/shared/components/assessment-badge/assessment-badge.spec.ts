import { TestBed } from '@angular/core/testing';
import type { AssessmentOutcome } from '../../models/site-data.models';
import { AssessmentBadge } from './assessment-badge';

function render(outcome: AssessmentOutcome): HTMLElement {
  const fixture = TestBed.createComponent(AssessmentBadge);
  fixture.componentRef.setInput('outcome', outcome);
  fixture.detectChanges();
  return fixture.nativeElement as HTMLElement;
}

describe('AssessmentBadge', () => {
  it('shows a hedged label and its own tone for every outcome, never color alone', () => {
    const shown = (['phishing_signs', 'probably_legitimate', 'unclear'] as const).map((outcome) => {
      const badge = render(outcome).querySelector('[data-testid="assessment-badge"]');
      return [badge?.textContent.trim(), badge?.getAttribute('data-tone')];
    });

    expect(shown).toEqual([
      ['Signs of phishing', 'critical'],
      ['Probably legitimate', 'good'],
      ['Unclear', 'neutral'],
    ]);
  });

  it('never calls anything confirmed', () => {
    const texts = (['phishing_signs', 'probably_legitimate', 'unclear'] as const).map(
      (outcome) => render(outcome).textContent,
    );
    expect(texts.join(' ').toLowerCase()).not.toContain('confirmed');
  });
});
