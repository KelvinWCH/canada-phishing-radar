import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import type { Observable } from 'rxjs';
import { NEVER, of, throwError } from 'rxjs';
import type { CandidatesFile, GraphFile } from '../shared/models/site-data.models';
import { MotionPreference } from '../shared/motion/motion-preference.service';
import { Clock } from '../shared/services/clock.service';
import { LiveActivityPoller } from '../shared/services/live-activity-poller.service';
import { LiveUpdates } from '../shared/services/live-updates.service';
import { SiteDataError, SiteDataLoader } from '../shared/services/site-data-loader.service';
import { buildLiveActivityFile } from '../shared/testing/live-activity-files';
import { buildNetworkFixture } from '../shared/testing/network-records';
import { NetworkPage } from './network-page';

const unavailable = (fileName: string): Observable<never> =>
  throwError(() => new SiteDataError(fileName, 'unavailable', `${fileName} could not be loaded.`));

async function render(
  graph: Observable<GraphFile>,
  candidates: Observable<CandidatesFile>,
  shouldSettle = true,
): Promise<HTMLElement> {
  TestBed.configureTestingModule({
    providers: [
      provideRouter([]),
      {
        provide: SiteDataLoader,
        useValue: { loadGraph: () => graph, loadCandidates: () => candidates },
      },
      {
        provide: LiveActivityPoller,
        useValue: {
          state: signal({
            latest: buildLiveActivityFile({ generatedAt: '2026-12-09T05:11:52Z' }),
            previous: null,
            hasPolled: true,
          }).asReadonly(),
          now: signal('2026-12-09T05:12:00Z').asReadonly(),
          watch: () => () => undefined,
        },
      },
      {
        provide: LiveUpdates,
        useValue: {
          version: signal(0).asReadonly(),
          checkedAt: signal<string | null>(null).asReadonly(),
          watch: () => () => undefined,
        },
      },
      { provide: Clock, useValue: { now: () => '2026-12-09T05:12:00Z' } },
      { provide: MotionPreference, useValue: { isReduced: () => true } },
    ],
  });
  const fixture = TestBed.createComponent(NetworkPage);
  fixture.detectChanges();
  if (shouldSettle) {
    await fixture.whenStable();
  }
  return fixture.nativeElement as HTMLElement;
}

describe('NetworkPage', { timeout: 30_000 }, () => {
  it('opens the live campaign map on the names with signs of phishing', async () => {
    const { graph, candidates } = buildNetworkFixture();
    const element = await render(
      of(graph),
      of({ generated_at: '2026-12-09T05:00:00Z', candidates: [...candidates] }),
    );

    expect(element.querySelector('h1')?.textContent).toBe('Suspected phishing domains');
    expect(element.querySelector('[data-testid="network-graph"]')).not.toBeNull();
    expect(
      element.querySelector('[data-testid="network-live-status"]')?.getAttribute('data-state'),
    ).toBe('live');
    const pressed = [...element.querySelectorAll('[data-testid="network-scope"] button')].filter(
      (button) => button.getAttribute('aria-pressed') === 'true',
    );
    expect(pressed.map((button) => button.textContent.trim())).toEqual(['Signs of phishing']);
  });

  it('says the network is not available when neither the graph nor the candidates load', async () => {
    const element = await render(unavailable('graph.json'), unavailable('candidates.json'));

    expect(element.querySelector('[data-testid="network-graph"]')).toBeNull();
    expect(element.querySelector('h1')?.textContent).toBe('Suspected phishing domains');
    expect(element.textContent).toContain('The network is not available right now.');
  });

  it('shows the loading state while the files load', async () => {
    const element = await render(NEVER, NEVER, false);

    expect(element.querySelector('h1.visually-hidden')?.textContent).toBe(
      'Suspected phishing domains',
    );
    expect(element.querySelector('[aria-busy="true"]')?.textContent).toContain('Loading');
    expect(element.querySelector('[data-testid="network-graph"]')).toBeNull();
  });
});
