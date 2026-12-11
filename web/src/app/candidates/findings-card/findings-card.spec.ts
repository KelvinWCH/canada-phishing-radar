import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { NO_ASSESSMENT_REASONS_MESSAGE } from '../../shared/constants/candidate-detail-view.constants';
import type { AssessmentView } from '../../shared/models/candidate-detail-view.models';
import type { EvidenceFactsView } from '../models/evidence-facts-view.models';
import { FindingsCard } from './findings-card';

const ASSESSMENT: AssessmentView = {
  outcome: 'phishing_signs',
  reasons: [
    {
      kind: 'newly_registered',
      label: 'Newly registered',
      detail: 'Registered on 2026-12-08, 1 day before we first saw it',
      pointsTo: 'phishing_signs',
      direction: { label: 'Points to phishing', tone: 'critical', icon: 'pi pi-arrow-up-right' },
    },
  ],
};

const EVIDENCE: EvidenceFactsView = {
  rows: [
    {
      kind: 'registration',
      label: 'Registered',
      icon: 'pi pi-calendar',
      value: 'Dec 8, 2026',
      isValueSuspected: false,
      detail: 'Through Example Registrar',
      shared: {
        text: 'Shared with 3 other candidates',
        queryParams: { registrar: 'example-registrar' },
      },
      sharedFact: 'registrar',
    },
    {
      kind: 'destination',
      label: 'Took visitors to',
      icon: 'pi pi-directions',
      value: 'other-site[.]example',
      isValueSuspected: true,
      detail: null,
      shared: null,
      sharedFact: null,
    },
  ],
  missingText: 'Not found yet: hosting record, page capture',
};

async function render(
  assessment: AssessmentView,
  evidence: EvidenceFactsView,
): Promise<HTMLElement> {
  TestBed.configureTestingModule({ providers: [provideRouter([])] });
  const fixture = TestBed.createComponent(FindingsCard);
  fixture.componentRef.setInput('assessment', assessment);
  fixture.componentRef.setInput('evidence', evidence);
  await fixture.whenStable();
  return fixture.nativeElement as HTMLElement;
}

function textOf(element: Element | null | undefined): string {
  return (element?.textContent ?? '').replace(/\s+/g, ' ').trim();
}

describe('FindingsCard', () => {
  it('gives each reason its direction, the fact and why that kind of fact matters', async () => {
    const element = await render(ASSESSMENT, EVIDENCE);

    expect(textOf(element.querySelector('h2'))).toBe('Evidence');
    expect(element.querySelector('app-assessment-badge')).not.toBeNull();
    const reasons = [...element.querySelectorAll('[data-testid="assessment-reasons"] .reason')];
    expect(reasons).toHaveLength(1);
    expect(reasons[0]?.getAttribute('data-points-to')).toBe('phishing_signs');
    expect(reasons[0]?.getAttribute('data-tone')).toBe('critical');
    expect(textOf(reasons[0]?.querySelector('.visually-hidden'))).toBe('Points to phishing:');
    expect(textOf(reasons[0]?.querySelector('.reason-label'))).toBe('Newly registered.');
    expect(textOf(reasons[0]?.querySelector('.reason-detail'))).toBe(
      'Registered on 2026-12-08, 1 day before we first saw it',
    );
    expect(reasons[0]?.querySelector('.reason-meaning')).toBeNull();
  });

  it('lists the records, counts the shared ones and never links a suspected host', async () => {
    const element = await render(ASSESSMENT, EVIDENCE);

    const rows = [...element.querySelectorAll('[data-testid="evidence-fact"]')];
    expect(rows.map((row) => row.getAttribute('data-kind'))).toEqual([
      'registration',
      'destination',
    ]);
    const shared = rows[0]?.querySelector('[data-testid="shared-link"]');
    expect(shared?.tagName).toBe('SPAN');
    expect(shared?.getAttribute('data-fact')).toBe('registrar');
    expect(textOf(shared)).toBe('Shared with 3 other candidates');
    expect(textOf(rows[1]?.querySelector('.value'))).toBe('other-site[.]example');
    expect(rows[1]?.querySelector('a')).toBeNull();
    expect(textOf(element.querySelector('[data-testid="evidence-missing"]'))).toBe(
      'Not found yet: hosting record, page capture',
    );
  });

  it('says so when the assessment gives no reasons, and leaves out the key', async () => {
    const element = await render(
      { outcome: 'unclear', reasons: [] },
      { ...EVIDENCE, missingText: null },
    );

    expect(textOf(element.querySelector('[data-testid="assessment-no-reasons"]'))).toBe(
      NO_ASSESSMENT_REASONS_MESSAGE,
    );
    expect(element.querySelector('.key')).toBeNull();
    expect(element.querySelector('[data-testid="evidence-missing"]')).toBeNull();
  });
});
