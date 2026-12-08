import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { LiveActivityPoller } from '../../services/live-activity-poller.service';
import { buildNetworkFixture } from '../../testing/network-records';
import { buildNetwork } from '../network-model';
import { buildNetworkIndex, buildNetworkReadout } from '../network-view';
import { NetworkPanel } from './network-panel';

const { candidates, graph } = buildNetworkFixture();
const NETWORK = buildNetwork({ graph, candidates, scope: 'all' });
const INDEX = buildNetworkIndex(NETWORK);
const HINT = 'Hover or select a name to see what it is tied to.';

function render(
  focusId: string | null,
  options: { readonly isMap?: boolean; readonly isPinned?: boolean } = {},
): {
  readonly element: HTMLElement;
  readonly panel: NetworkPanel;
  readonly detectChanges: () => void;
} {
  const fixture = TestBed.createComponent(NetworkPanel);
  fixture.componentRef.setInput('network', NETWORK);
  fixture.componentRef.setInput('readout', buildNetworkReadout(NETWORK, INDEX, focusId));
  fixture.componentRef.setInput('isMap', options.isMap ?? false);
  fixture.componentRef.setInput('isPinned', options.isPinned ?? false);
  fixture.componentRef.setInput('publishedAt', '2026-12-09T05:00:00Z');
  fixture.componentRef.setInput('emptyHint', HINT);
  fixture.detectChanges();
  return {
    element: fixture.nativeElement as HTMLElement,
    panel: fixture.componentInstance,
    detectChanges: () => {
      fixture.detectChanges();
    },
  };
}

function collapse(text: string | undefined): string {
  return (text ?? '').replace(/\s+/g, ' ').trim();
}

describe('NetworkPanel', { timeout: 30_000 }, () => {
  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        { provide: LiveActivityPoller, useValue: { now: signal('2026-12-09T05:12:00Z') } },
      ],
    });
  });

  it('sums the network up with its most shared signals before anything is focused', () => {
    const { element } = render(null);
    expect(collapse(element.querySelector('[data-testid="network-summary"]')?.textContent)).toBe(
      '7 domains across 2 brands, tied by 2 shared signals',
    );
    const shared = [...element.querySelectorAll('ul[aria-label="Most shared"] .share')].map(
      (share) => [...share.querySelectorAll('span')].map((part) => part.textContent.trim()),
    );
    expect(shared).toEqual([
      ['Same IP', '3 domains', '203[.]0[.]113[.]7'],
      ['Shared certificate', '2 domains', 'sha256:00ff'],
    ]);
    expect(collapse(element.querySelector('[data-testid="network-hint"]')?.textContent)).toBe(HINT);
    expect(element.querySelector('[data-testid="network-search"]')).toBeNull();
  });

  it('describes a focused candidate, with links to its record and its ties by id only', () => {
    const { element, panel } = render('aaaaaaaaaaa2', { isPinned: true });
    const readout = element.querySelector('[data-testid="network-readout"]');
    expect(readout?.getAttribute('aria-live')).toBe('polite');
    expect(readout?.querySelector('.focus-name')?.textContent.trim()).toBe(
      'aaaaaaaaaaa2-login[.]example',
    );
    expect(collapse(readout?.querySelector('.readout-line')?.textContent)).toMatch(
      /^PolarPay lookalike · first seen /,
    );
    expect(
      [...(readout?.querySelectorAll('a') ?? [])].map((link) => link.getAttribute('href')),
    ).toEqual(['/candidates/aaaaaaaaaaa2', '/candidates/aaaaaaaaaaa1', '/candidates/bbbbbbbbbbb1']);
    let clearedCount = 0;
    panel.cleared.subscribe(() => {
      clearedCount += 1;
    });
    readout?.querySelector<HTMLButtonElement>('button.clear')?.click();
    expect(clearedCount).toBe(1);
  });

  it('on the map, is the details of the selection, closed with its own button', () => {
    const { element, panel } = render('aaaaaaaaaaa2', { isMap: true, isPinned: true });
    expect(element.querySelector('[data-testid="network-summary"]')).toBeNull();
    expect(element.querySelector('[data-testid="network-search"]')).toBeNull();
    expect(element.querySelector('button.clear')).toBeNull();
    const record = element.querySelector('[data-testid="network-open-record"]');
    expect(record?.getAttribute('href')).toBe('/candidates/aaaaaaaaaaa2');
    expect(record?.classList.contains('is-primary')).toBe(true);
    let clearedCount = 0;
    panel.cleared.subscribe(() => {
      clearedCount += 1;
    });
    const close = element.querySelector<HTMLButtonElement>('[data-testid="network-details-close"]');
    expect(close?.getAttribute('aria-label')).toBe('Close the details');
    close?.click();
    expect(clearedCount).toBe(1);
  });
});
