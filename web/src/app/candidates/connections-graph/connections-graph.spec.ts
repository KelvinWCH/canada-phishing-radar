import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import type { CandidateRecord } from '../../shared/models/site-data.models';
import { buildCandidateRecord } from '../../shared/testing/candidate-records';
import { buildConnectionsGraph } from '../connections-graph-view';
import type { ConnectionsGraphView } from '../models/connections-graph-view.models';
import { ConnectionsGraph } from './connections-graph';

const REGISTRATION = {
  registered_on: '2026-12-01',
  registrar: 'Example Registrar, Inc.',
  age_days: 8,
};
const HOSTING = { asn: 64500, asn_name: 'Example Hosting', country: 'CA' };

const subject = buildCandidateRecord({
  candidate_id: 'aaaaaaaaaaaa',
  registration: REGISTRATION,
  hosting: HOSTING,
});

function buildOther(id: string, overrides: Partial<CandidateRecord>): CandidateRecord {
  return buildCandidateRecord({
    candidate_id: id,
    display_domain_name: `${id}-login[.]example`,
    ...overrides,
  });
}

function buildView(): ConnectionsGraphView {
  const view = buildConnectionsGraph({
    candidate: subject,
    candidates: [
      subject,
      buildOther('bbbbbbbbbbb1', {
        registration: REGISTRATION,
        risk_score: 0.9,
        risk_level: 'high',
      }),
      buildOther('bbbbbbbbbbb2', { registration: REGISTRATION, hosting: HOSTING, risk_score: 0.4 }),
      buildOther('bbbbbbbbbbb3', { hosting: HOSTING, risk_score: 0.2, risk_level: 'low' }),
    ],
    campaign: null,
    graph: null,
  });
  if (view === null) {
    throw new Error('expected a connections graph');
  }
  return view;
}

async function render(view: ConnectionsGraphView): Promise<{
  readonly element: HTMLElement;
  readonly settle: () => Promise<void>;
}> {
  TestBed.configureTestingModule({ providers: [provideRouter([])] });
  const fixture = TestBed.createComponent(ConnectionsGraph);
  fixture.componentRef.setInput('view', view);
  await fixture.whenStable();
  return {
    element: fixture.nativeElement as HTMLElement,
    settle: () => fixture.whenStable(),
  };
}

function textOf(element: Element | null | undefined): string {
  return (element?.textContent ?? '').replace(/\s+/g, ' ').trim();
}

describe('ConnectionsGraph', () => {
  it('draws a dot for each connected name, linked to its record by id and out of the tab order', async () => {
    const { element } = await render(buildView());

    expect(textOf(element.querySelector('h2'))).toBe('Connected to 3 other names');
    const dots = [...element.querySelectorAll('[data-testid="connection-name"]')];
    expect(dots.map((dot) => dot.getAttribute('data-id')).sort()).toEqual([
      'bbbbbbbbbbb1',
      'bbbbbbbbbbb2',
      'bbbbbbbbbbb3',
    ]);
    for (const dot of dots) {
      expect(dot.getAttribute('href')).toBe(`/candidates/${dot.getAttribute('data-id') ?? ''}`);
      expect(dot.getAttribute('tabindex')).toBe('-1');
    }
    expect(element.querySelector('svg')?.getAttribute('aria-hidden')).toBe('true');
    expect(textOf(element.querySelector('.visually-hidden'))).toBe(
      'Their levels: 1 high, 1 medium, 1 low.',
    );
  });

  it('lists what it shares, each row linked to the map on this name', async () => {
    const { element } = await render(buildView());

    const rows = [...element.querySelectorAll('[data-testid="connection-hub"]')];
    expect(rows.map((row) => row.getAttribute('data-hub-id'))).toEqual([
      'record:asn',
      'record:registrar',
    ]);
    expect(textOf(rows[0]?.querySelector('.hub-label'))).toBe('Same network');
    expect(textOf(rows[0]?.querySelector('.hub-value'))).toBe('Example Hosting · AS64500');
    const link = rows[1]?.querySelector('[data-testid="connection-hub-link"]');
    expect(textOf(link)).toBe('2 others');
    expect(link?.getAttribute('href')).toBe('/?focus=aaaaaaaaaaaa');
    const labels = [...element.querySelectorAll('.stage-label')].map((label) => textOf(label));
    expect(labels).toEqual(['Same network · 2', 'Same registrar · 2', 'This site']);
  });

  it('names the dot under the pointer, and lights the names a hovered row shares', async () => {
    const { element, settle } = await render(buildView());
    const readout = element.querySelector('[data-testid="connections-readout"]');
    expect(textOf(readout?.querySelector('.on-mouse'))).toBe(
      'Point at a dot to see its name, drag it to move it, or click to open it.',
    );

    const dot = element.querySelector('[data-testid="connection-name"][data-id="bbbbbbbbbbb2"]');
    dot?.dispatchEvent(new Event('pointerenter'));
    await settle();
    expect(textOf(readout?.querySelector('.readout-name'))).toBe('bbbbbbbbbbb2-login[.]example');
    expect(textOf(readout?.querySelector('.readout-detail'))).toBe(
      '0.40 · Same network, same registrar',
    );
    expect(dot?.getAttribute('data-state')).toBe('focus');

    const row = element.querySelector(
      '[data-testid="connection-hub"][data-hub-id="record:registrar"]',
    );
    row?.dispatchEvent(new Event('pointerenter'));
    await settle();
    const states = Object.fromEntries(
      [...element.querySelectorAll('[data-testid="connection-name"]')].map((name) => [
        name.getAttribute('data-id') ?? '',
        name.getAttribute('data-state') ?? '',
      ]),
    );
    expect(states).toEqual({ bbbbbbbbbbb1: 'lit', bbbbbbbbbbb2: 'lit', bbbbbbbbbbb3: 'dim' });
    expect(textOf(readout?.querySelector('.readout-name'))).toBe('Same registrar');
    expect(textOf(readout?.querySelector('.readout-detail'))).toBe('2 others');
  });
});
