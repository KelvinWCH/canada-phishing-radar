import { TestBed } from '@angular/core/testing';
import type { TrainingSummary } from '../models/how-it-works-view.models';
import { TrainingCard } from './training-card';

const SUMMARY: TrainingSummary = {
  sourcesText: 'Learned from the PhiUSIIL dataset (UCI) and four phishing feeds, split by domain.',
  fineTuningText: 'Fine-tuned on 14 reviewed live names: 6 real lookalikes and 8 false alarms.',
  sources: [
    {
      name: 'PhiUSIIL Phishing URL dataset',
      note: 'UCI, CC BY 4.0',
      phishingText: '100',
      legitimateText: '700',
    },
    {
      name: 'Four phishing feeds',
      note: 'PhishTank, OpenPhish, Phishunt, Phishing.Database',
      phishingText: '200',
      legitimateText: '—',
    },
  ],
  splitText: 'Split 70 / 15 / 15 by domain into training, validation and test sets.',
  fineTuning: [
    {
      name: 'Reviewed live names',
      note: 'labelled from their stored evidence',
      lookalikeText: '6',
      otherText: '8',
    },
  ],
};

async function render(training: TrainingSummary | null): Promise<HTMLElement> {
  const fixture = TestBed.createComponent(TrainingCard);
  fixture.componentRef.setInput('training', training);
  await fixture.whenStable();
  return fixture.nativeElement as HTMLElement;
}

describe('TrainingCard', () => {
  it('names the sources and the fine-tuning, with the counts behind a disclosure', async () => {
    const element = await render(SUMMARY);

    expect(element.querySelector('h3')?.textContent).toBe('Training data');
    const lead = element.querySelector('[data-testid="training-lead"]')?.textContent ?? '';
    expect(lead).toContain('Learned from the PhiUSIIL dataset (UCI)');
    expect(lead).toContain('Fine-tuned on 14 reviewed live names');
    const details = element.querySelector<HTMLDetailsElement>('[data-testid="training-details"]');
    expect(details?.open).toBe(false);
    expect(details?.querySelector('summary')?.textContent.trim()).toBe('Show sources');
    expect(
      [...element.querySelectorAll('[data-testid="training-sources"] tbody tr')].map((row) =>
        [...row.querySelectorAll('td')].map((cell) => cell.textContent.trim()),
      ),
    ).toEqual([
      ['100', '700'],
      ['200', '—'],
    ]);
    expect(
      element.querySelector('[data-testid="training-fine-tuning"] tbody th')?.textContent,
    ).toContain('Reviewed live names');
  });

  it('says the model is not trained yet without a summary', async () => {
    const element = await render(null);

    expect(element.textContent).toContain('The model is not trained yet.');
    expect(element.querySelector('details')).toBeNull();
  });
});
