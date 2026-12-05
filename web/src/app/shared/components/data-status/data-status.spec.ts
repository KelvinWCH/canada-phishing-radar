import { TestBed } from '@angular/core/testing';
import type { Observable } from 'rxjs';
import { of, throwError } from 'rxjs';
import type { DatasetKind, SiteManifest } from '../../models/site-data.models';
import { Clock } from '../../services/clock.service';
import { SiteDataLoader } from '../../services/site-data-loader.service';
import { DataStatus } from './data-status';

function buildManifest(datasetKind: DatasetKind): SiteManifest {
  return {
    dataset_kind: datasetKind,
    files: ['overview.json'],
    generated_at: '2026-12-09T05:00:00Z',
    model_version: 'test-model',
    pipeline_version: '0.0.0',
    schema_version: 1,
    sources: [],
  };
}

async function render(
  manifest: () => Observable<SiteManifest>,
  now = '2026-12-09T05:12:00Z',
): Promise<HTMLElement> {
  TestBed.configureTestingModule({
    providers: [
      { provide: SiteDataLoader, useValue: { loadManifest: manifest } },
      { provide: Clock, useValue: { now: () => now } },
    ],
  });
  const fixture = TestBed.createComponent(DataStatus);
  await fixture.whenStable();
  return fixture.nativeElement as HTMLElement;
}

describe('DataStatus', () => {
  it('says how long ago the data was published, and flags the demo dataset', async () => {
    const element = await render(() => of(buildManifest('synthetic-demo')));
    const status = element.querySelector('[data-testid="data-status"]');
    expect(status?.querySelector('.freshness')?.textContent.trim()).toBe('Updated 12 min ago');
    expect(status?.querySelector('.demo-tag')?.textContent.trim()).toBe('Demo data');
  });

  it('shows no demo flag for live data', async () => {
    const element = await render(() => of(buildManifest('live')));
    expect(element.querySelector('[data-testid="data-status"]')).not.toBeNull();
    expect(element.querySelector('.demo-tag')).toBeNull();
  });

  it('says the radar is paused once live data is more than an hour old', async () => {
    const element = await render(() => of(buildManifest('live')), '2026-12-09T08:00:00Z');
    const freshness = element.querySelector('[data-testid="data-freshness"]');
    expect(freshness?.textContent.trim()).toBe('Paused · updated 3 h ago');
    expect(freshness?.classList.contains('is-paused')).toBe(true);
    expect(freshness?.querySelector('.pr-live-dot')).toBeNull();
  });

  it('never calls the demo dataset paused', async () => {
    const element = await render(() => of(buildManifest('synthetic-demo')), '2026-12-12T05:00:00Z');
    const freshness = element.querySelector('[data-testid="data-freshness"]');
    expect(freshness?.textContent.trim()).toBe('Updated 3 d ago');
    expect(freshness?.classList.contains('is-paused')).toBe(false);
  });

  it('says there is no data when the manifest cannot be read', async () => {
    const element = await render(() => throwError(() => new Error('offline')));
    expect(element.querySelector('[data-testid="data-status"]')).toBeNull();
    expect(element.querySelector('.freshness.is-stale')?.textContent.trim()).toBe('No data');
  });
});
