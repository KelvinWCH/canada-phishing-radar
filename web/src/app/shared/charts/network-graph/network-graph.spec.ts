import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import type { NetworkVariant } from '../../models/network-graph.models';
import type { CandidateRecord, GraphFile } from '../../models/site-data.models';
import { MotionPreference } from '../../motion/motion-preference.service';
import { LiveActivityPoller } from '../../services/live-activity-poller.service';
import { LiveUpdates } from '../../services/live-updates.service';
import { buildManyNames, buildNetworkFixture } from '../../testing/network-records';
import { NetworkGraph } from './network-graph';

const NO_DATA: {
  readonly graph: GraphFile | null;
  readonly candidates: readonly CandidateRecord[] | null;
} = { graph: null, candidates: null };

async function render(
  data: {
    readonly graph: GraphFile | null;
    readonly candidates: readonly CandidateRecord[] | null;
  },
  variant: NetworkVariant = 'embedded',
): Promise<HTMLElement> {
  const fixture = TestBed.createComponent(NetworkGraph);
  fixture.componentRef.setInput('graph', data.graph);
  fixture.componentRef.setInput('candidates', data.candidates);
  fixture.componentRef.setInput('publishedAt', '2026-12-09T05:00:00Z');
  fixture.componentRef.setInput('variant', variant);
  fixture.componentRef.setInput('heading', 'Campaign network');
  await fixture.whenStable();
  return fixture.nativeElement as HTMLElement;
}

describe('NetworkGraph', { timeout: 30_000 }, () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        { provide: MotionPreference, useValue: { isReduced: signal(true) } },
        {
          provide: LiveUpdates,
          useValue: { version: signal(0), checkedAt: signal(null), watch: () => () => undefined },
        },
        { provide: LiveActivityPoller, useValue: { now: signal('2026-12-09T05:12:00Z') } },
      ],
    });
  });

  it('describes its stage in words, with zoom controls and the summary beside it', async () => {
    const element = await render(buildNetworkFixture());
    const stage = element.querySelector('[data-testid="network-graph"]');
    expect(stage?.getAttribute('role')).toBe('group');
    expect(stage?.getAttribute('tabindex')).toBe('0');
    expect(stage?.getAttribute('aria-label')).toBe(
      'Network of 7 domains across 2 brands, with 2 shared signals tying 1 campaign. ' +
        'Arrow keys pan, plus and minus zoom, and 0 shows the whole network.',
    );
    const controls = [...element.querySelectorAll('.toolbar [aria-label]')].map((control) =>
      control.getAttribute('aria-label'),
    );
    expect(controls).toEqual([
      'Zoom in',
      'Zoom out',
      'Show the whole network',
      'Replay how the network grew',
      'Open the full map',
    ]);
    expect(element.querySelector('[data-testid="network-open-map"]')?.getAttribute('href')).toBe(
      '/',
    );
    expect(element.querySelector('[data-testid="network-summary"]')?.textContent).toContain(
      'domains across',
    );
    expect(element.querySelector('.stage-column .empty')).toBeNull();
  });

  it('says there is nothing to show yet without data', async () => {
    const element = await render(NO_DATA);
    expect(element.querySelector('.stage-column .empty')?.textContent).toBe(
      'No candidates to show yet.',
    );
    expect(
      element.querySelector<HTMLButtonElement>('[data-testid="network-replay"]')?.disabled,
    ).toBe(true);
    expect(element.querySelectorAll('[data-testid="network-node"]')).toHaveLength(0);
  });

  it('as the map, docks its explorer with the title, scope switch and key, and its band', async () => {
    const element = await render(buildNetworkFixture(), 'map');
    const side = element.querySelector('[data-testid="network-side"]');
    expect(side?.querySelector('h1')?.textContent).toBe('Campaign network');
    expect(side?.querySelector('[data-testid="network-map-summary"]')?.textContent).toBe(
      'All 7 names.',
    );
    const scope = side?.querySelector('[data-testid="network-scope"]');
    expect(
      [...(scope?.querySelectorAll('button') ?? [])].map((button) => [
        button.textContent.trim(),
        button.getAttribute('aria-pressed'),
      ]),
    ).toEqual([
      ['Signs of phishing', 'false'],
      ['All names', 'true'],
    ]);
    const key = side?.querySelector('[data-testid="map-key"]');
    const keyHeading = side?.querySelector(`#${key?.getAttribute('aria-labelledby') ?? ''}`);
    expect(keyHeading?.textContent).toBe('Key');
    expect(side?.querySelector('[data-testid="network-search"]')).not.toBeNull();
    expect(element.querySelector('[data-testid="network-open-map"]')).toBeNull();
    expect(element.querySelector('[data-testid="network-details"]')).toBeNull();
    expect(element.querySelector('[data-testid="network-band"]')).toBeNull();
    expect(element.querySelector('[data-testid="network-newest-item"]')).toBeNull();
  });

  it('groups the names of a big map, and says so in the key and to screen readers', async () => {
    const element = await render(buildManyNames(), 'map');
    expect(element.querySelector('[data-testid="legend-bundle"]')).not.toBeNull();
    expect(element.querySelector('[data-testid="map-guide"]')?.textContent).toContain(
      'each number a group',
    );
    expect(
      element.querySelector('[data-testid="network-graph"]')?.getAttribute('aria-label'),
    ).toContain('Linked names, and names older than a week, are drawn as numbered groups.');
  });

  it('leaves a small map whole', async () => {
    const element = await render(buildNetworkFixture(), 'map');
    expect(element.querySelector('[data-testid="legend-bundle"]')).toBeNull();
    expect(element.querySelector('[data-testid="map-guide"]')?.textContent).toContain('to see why');
  });
});
