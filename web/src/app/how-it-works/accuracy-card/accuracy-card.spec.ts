import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { MotionPreference } from '../../shared/motion/motion-preference.service';
import type { AccuracySummary } from '../models/how-it-works-view.models';
import { AccuracyCard } from './accuracy-card';

const SUMMARY: AccuracySummary = {
  testedText: '65,516',
  flaggedRightInTen: 9,
  caughtInTen: 5,
  caughtText: 'about half',
  label: '9 in 10 names it flags are phishing, and it catches about half of all phishing names.',
};

async function render(accuracy: AccuracySummary | null): Promise<HTMLElement> {
  TestBed.configureTestingModule({
    providers: [
      provideRouter([]),
      { provide: MotionPreference, useValue: { isReduced: () => true } },
    ],
  });
  const fixture = TestBed.createComponent(AccuracyCard);
  fixture.componentRef.setInput('accuracy', accuracy);
  await fixture.whenStable();
  return fixture.nativeElement as HTMLElement;
}

describe('AccuracyCard', () => {
  it('says how often the name score is right, in words and in two rows of ten dots', async () => {
    const element = await render(SUMMARY);

    expect(element.querySelector('h3')?.textContent).toBe('Accuracy on held-out names');
    expect(
      element
        .querySelector('[data-testid="accuracy-lead"]')
        ?.textContent.replace(/\s+/g, ' ')
        .trim(),
    ).toBe(
      'On 65,516 held-out names, 9 in 10 high scores were phishing, and it caught about half of all phishing.',
    );
    expect(element.querySelector('[role="img"]')?.getAttribute('aria-label')).toBe(SUMMARY.label);
    const meters = element.querySelectorAll('app-dot-meter');
    expect(meters).toHaveLength(2);
    expect(meters[0]?.querySelectorAll('.dot.is-filled')).toHaveLength(9);
    expect(meters[1]?.querySelectorAll('.dot.is-filled')).toHaveLength(5);
    expect(element.querySelector('[data-testid="accuracy-model-link"]')?.getAttribute('href')).toBe(
      '/model',
    );
  });

  it('says the model is not trained yet without a summary', async () => {
    const element = await render(null);

    expect(element.textContent).toContain('The model is not trained yet.');
    expect(element.querySelector('app-dot-meter')).toBeNull();
  });
});
