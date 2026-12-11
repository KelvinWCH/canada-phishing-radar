import { TestBed } from '@angular/core/testing';
import type { NetworkModel, NetworkScope } from '../../models/network-model.models';
import { buildNetworkFixture, buildNetworkSighting } from '../../testing/network-records';
import { brandHubId, buildNetwork } from '../network-model';
import { MapExplorer } from './map-explorer';

const { candidates, graph } = buildNetworkFixture();
const NETWORK = buildNetwork({ graph, candidates, scope: 'all' });

function render(
  options: {
    readonly network?: NetworkModel;
    readonly scope?: NetworkScope;
    readonly selectedId?: string | null;
  } = {},
): {
  readonly element: HTMLElement;
  readonly explorer: MapExplorer;
  readonly detectChanges: () => void;
} {
  const fixture = TestBed.createComponent(MapExplorer);
  fixture.componentRef.setInput('network', options.network ?? NETWORK);
  fixture.componentRef.setInput('scope', options.scope ?? 'signal');
  fixture.componentRef.setInput('selectedId', options.selectedId ?? null);
  fixture.detectChanges();
  return {
    element: fixture.nativeElement as HTMLElement,
    explorer: fixture.componentInstance,
    detectChanges: () => {
      fixture.detectChanges();
    },
  };
}

function search(element: HTMLElement, text: string): HTMLInputElement | null {
  const input = element.querySelector<HTMLInputElement>('[data-testid="network-search"]');
  if (input) {
    input.value = text;
    input.dispatchEvent(new Event('input'));
  }
  return input;
}

describe('MapExplorer', { timeout: 30_000 }, () => {
  it('finds a brand by name and chooses the first match with Enter', () => {
    const { element, explorer, detectChanges } = render();
    const chosen: string[] = [];
    explorer.nodeChosen.subscribe((nodeId) => {
      chosen.push(nodeId);
    });
    const input = search(element, 'maple');
    expect(element.querySelector(`label[for="${input?.id ?? ''}"]`)?.textContent).toBe(
      'Find a name or a brand',
    );
    detectChanges();
    const first = element.querySelector('[data-testid="network-search-results"] .result');
    expect(first?.querySelector('.result-name')?.textContent).toBe('Maple Mutual');
    expect(first?.querySelector('.result-meta')?.textContent).toBe('2 names');
    input?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
    expect(chosen).toEqual([brandHubId('maplemutual')]);
  });

  it('says when nothing matches', () => {
    const { element, detectChanges } = render();
    search(element, 'nothing-like-it');
    detectChanges();
    expect(element.querySelector('[data-testid="network-search-results"]')).toBeNull();
    expect(element.querySelector('.no-match')?.textContent).toBe('No name or brand matches.');
  });

  it('switches what the map shows, the current choice pressed', () => {
    const { element, explorer } = render({ scope: 'signal' });
    const scopes: NetworkScope[] = [];
    explorer.scopeChange.subscribe((scope) => {
      scopes.push(scope);
    });
    const buttons = [
      ...element.querySelectorAll<HTMLButtonElement>('[data-testid="network-scope"] button'),
    ];
    expect(buttons.map((button) => button.textContent.trim())).toEqual([
      'Signs of phishing',
      'All names',
    ]);
    expect(buttons.map((button) => button.getAttribute('aria-pressed'))).toEqual(['true', 'false']);
    buttons[1]?.click();
    expect(scopes).toEqual(['all']);
  });

  it('lists every brand with its names on the map, the busiest first, and selects one', () => {
    const { element, explorer } = render({ selectedId: brandHubId('polarpay') });
    const chosen: string[] = [];
    explorer.nodeChosen.subscribe((nodeId) => {
      chosen.push(nodeId);
    });
    const brands = [...element.querySelectorAll<HTMLButtonElement>('[data-testid="map-brand"]')];
    expect(brands.map((brand) => brand.querySelector('.brand-name')?.textContent)).toEqual([
      'PolarPay',
      'Maple Mutual',
    ]);
    expect(brands.map((brand) => brand.querySelector('.brand-count')?.textContent.trim())).toEqual([
      '5 names',
      '2 names',
    ]);
    expect(brands.map((brand) => brand.getAttribute('aria-pressed'))).toEqual(['true', 'false']);
    brands[1]?.click();
    expect(chosen).toEqual([brandHubId('maplemutual')]);
  });

  it('keys the names just seen only while the map draws some', () => {
    expect(render().element.querySelector('[data-testid="legend-sighting"]')).toBeNull();
    const network = buildNetwork({
      graph,
      candidates,
      scope: 'all',
      sightings: [buildNetworkSighting({ id: 'ccccccccccc1' })],
    });
    expect(
      render({ network }).element.querySelector('[data-testid="legend-sighting"]')?.textContent,
    ).toContain('Not scored yet');
  });
});
