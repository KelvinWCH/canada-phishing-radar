import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import type { Observable } from 'rxjs';
import { of, throwError } from 'rxjs';
import type { CandidateDetailsFile, CandidatesFile } from '../../shared/models/site-data.models';
import { MotionPreference } from '../../shared/motion/motion-preference.service';
import { SiteDataError, SiteDataLoader } from '../../shared/services/site-data-loader.service';
import {
  buildAssessment,
  buildCandidateDetailRecord,
  buildCandidateRecord,
} from '../../shared/testing/candidate-records';
import { CandidateDetailPage } from './candidate-detail-page';

const CANDIDATES: CandidatesFile = {
  generated_at: '2026-12-09T05:00:00Z',
  candidates: [buildCandidateRecord({ assessment: buildAssessment('phishing_signs') })],
};

const DETAILS: CandidateDetailsFile = {
  generated_at: '2026-12-09T05:00:00Z',
  candidates: [buildCandidateDetailRecord()],
};

const unavailable = (fileName: string): Observable<never> =>
  throwError(() => new SiteDataError(fileName, 'unavailable', `${fileName} could not be loaded.`));

async function render(
  id: string,
  details: Observable<CandidateDetailsFile | null>,
): Promise<HTMLElement> {
  TestBed.configureTestingModule({
    providers: [
      provideRouter([]),
      {
        provide: SiteDataLoader,
        useValue: {
          loadCandidates: () => of(CANDIDATES),
          loadCandidateDetails: () => details,
          loadModel: () => of(null),
          loadCombinedScore: () => of(null),
          loadCampaigns: () => unavailable('campaigns.json'),
          loadRegulatorWarnings: () => unavailable('regulator-warnings.json'),
          loadBrands: () => unavailable('brands.json'),
          loadGraph: () => unavailable('graph.json'),
          loadModelInsights: () => of(null),
        },
      },
      { provide: MotionPreference, useValue: { isReduced: () => true } },
    ],
  });
  const fixture = TestBed.createComponent(CandidateDetailPage);
  fixture.componentRef.setInput('id', id);
  await fixture.whenStable();
  return fixture.nativeElement as HTMLElement;
}

describe('CandidateDetailPage', { timeout: 30_000 }, () => {
  it('shows the suspected name defanged, how the model reached its score and the assessment', async () => {
    const element = await render('0123456789ab', of(DETAILS));

    expect(element.querySelector('[data-testid="candidate-title"]')?.textContent).toContain(
      'polarpay-login[.]example',
    );
    expect(element.querySelector('.pr-eyebrow')?.textContent.replace(/\s+/g, ' ').trim()).toBe(
      'Suspected lookalike of PolarPay',
    );
    expect(element.querySelector('.pr-eyebrow a')).toBeNull();
    expect(element.querySelector('.pr-back-link')?.getAttribute('href')).toBe(
      '/?focus=0123456789ab',
    );
    expect(element.querySelector('[data-testid="score-waterfall"]')).not.toBeNull();
    expect(
      element
        .querySelector('[data-testid="candidate-summary"] [data-testid="assessment-badge"]')
        ?.textContent.trim(),
    ).toBe('Signs of phishing');
    expect(element.querySelectorAll('[data-testid="assessment-badge"]')).toHaveLength(1);
    expect(
      element.querySelector('[data-testid="candidate-summary"] [data-testid="risk-badge"]'),
    ).toBeNull();
    expect(element.querySelector('[data-testid="assessment-reasons"]')?.textContent).toContain(
      'Registered on 2026-12-08, 1 day before we first saw it',
    );
    expect(element.querySelectorAll('[data-testid="name-variant"]')).toHaveLength(4);
    expect(element.querySelector('[data-testid="connections"]')).toBeNull();
  });

  it('falls back to the reason bars when the candidate details are not published', async () => {
    const element = await render('0123456789ab', of(null));

    expect(element.querySelector('[data-testid="candidate-title"]')).not.toBeNull();
    expect(element.querySelector('[data-testid="score-waterfall"]')).toBeNull();
    expect(element.querySelector('app-reason-bars')?.textContent).toContain(
      'Registered 2 days ago',
    );
    expect(element.querySelector('[data-testid="name-variants"]')).toBeNull();
  });

  it('says the candidate was not found for an id that is not published', async () => {
    const element = await render('ffffffffffff', of(DETAILS));

    expect(element.querySelector('h1')?.textContent).toBe('Candidate not found');
    expect(element.querySelector('[data-testid="candidate-title"]')).toBeNull();
  });
});
