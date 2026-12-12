import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import type { Observable } from 'rxjs';
import { of, throwError } from 'rxjs';
import type {
  JobStatus,
  LiveActivityFile,
  PipelineHealthFile,
  SiteManifest,
} from '../../shared/models/site-data.models';
import { Clock } from '../../shared/services/clock.service';
import { SiteDataError, SiteDataLoader } from '../../shared/services/site-data-loader.service';
import { LiveActivityPoller } from '../../shared/services/live-activity-poller.service';
import { SystemStatus } from './system-status';

function buildJob(name: string, state: JobStatus['state'], message: string | null): JobStatus {
  return {
    duration_seconds: 42,
    items: 120,
    last_finished_at: '2026-12-09T04:40:00Z',
    last_started_at: '2026-12-09T04:39:00Z',
    message,
    name,
    state,
  };
}

const HEALTH: PipelineHealthFile = {
  certificate_stream: {
    bandwidth_mbps: 14.5,
    certificates_per_minute: 900,
    connected: true,
    last_certificate_at: '2026-12-09T05:09:00Z',
  },
  generated_at: '2026-12-09T05:00:00Z',
  jobs: [
    buildJob('score_candidates', 'ok', null),
    buildJob('fetch-feeds', 'failed', 'Feed timed out'),
  ],
  sandbox: {
    captures_24h: 41,
    enabled: true,
    preflight: { checked_at: null, checks: [], passed: false },
    reason: null,
  },
  storage: { data_bytes: 2_000_000, disk_free_bytes: 40_000_000_000 },
  vpn: {
    checked_at: '2026-12-09T05:00:00Z',
    exit_city: 'Example City',
    exit_country: 'Exampleland',
    preflight: {
      checked_at: '2026-12-09T05:00:00Z',
      checks: [{ detail: null, name: 'Kill switch blocks traffic', passed: true }],
      passed: true,
    },
    status: 'up',
  },
};

const MANIFEST: SiteManifest = {
  schema_version: 1,
  generated_at: '2026-12-09T05:00:00Z',
  dataset_kind: 'synthetic-demo',
  pipeline_version: '0.1.0',
  model_version: 'risk-model-test',
  files: [],
  sources: [
    {
      id: 'example-feed',
      name: 'Example feed',
      url: 'https://feed.example.org/about',
      license: 'CC0 1.0',
      item_count: 120,
      last_fetched_at: '2026-12-09T04:00:00Z',
      last_status: 'ok',
    },
  ],
};

const unavailable = (fileName: string): Observable<never> =>
  throwError(() => new SiteDataError(fileName, 'unavailable', `${fileName} could not be loaded.`));

async function render(
  health: Observable<PipelineHealthFile>,
  now = '2026-12-09T05:10:00Z',
  latest: LiveActivityFile | null = null,
): Promise<HTMLElement> {
  TestBed.configureTestingModule({
    providers: [
      {
        provide: SiteDataLoader,
        useValue: {
          loadPipelineHealth: () => health,
          loadManifest: () => of(MANIFEST),
        },
      },
      { provide: Clock, useValue: { now: () => now } },
      {
        provide: LiveActivityPoller,
        useValue: {
          state: signal({ latest, previous: null, hasPolled: latest !== null }).asReadonly(),
          now: signal(now).asReadonly(),
          watch: () => () => undefined,
        },
      },
    ],
  });
  const fixture = TestBed.createComponent(SystemStatus);
  await fixture.whenStable();
  return fixture.nativeElement as HTMLElement;
}

function textOf(element: Element | null): string {
  return (element?.textContent ?? '').replace(/\s+/g, ' ').trim();
}

function badgeOf(element: HTMLElement, titleId: string): string {
  return textOf(
    element.querySelector(`section[aria-labelledby="${titleId}"] [data-testid="status-badge"]`),
  );
}

describe('SystemStatus', { timeout: 30_000 }, () => {
  it('shows the certificate stream, the last update and the jobs, failing jobs first', async () => {
    const element = await render(of(HEALTH));

    expect(element.querySelector('section.status')?.getAttribute('aria-label')).toBe('Status');
    expect(
      [...element.querySelectorAll('[data-testid="status-card"] h2')].map((heading) =>
        textOf(heading),
      ),
    ).toEqual(['Certificates', 'Last update', 'Jobs']);
    expect(textOf(element.querySelector('[data-testid="stream-rate"]'))).toBe('900 a minute');
    expect(badgeOf(element, 'stream-title')).toBe('Connected');
    expect(textOf(element.querySelector('[data-testid="last-update"]'))).toBe('10 min ago');
    expect(badgeOf(element, 'update-title')).toBe('On time');
    expect(badgeOf(element, 'jobs-title')).toBe('1 failed');
    const rows = [...element.querySelectorAll('[data-testid="job-row"]')];
    expect(rows.map((row) => textOf(row.querySelector('.job-name')))).toEqual([
      'Fetch feeds',
      'Score candidates',
    ]);
    expect(rows.map((row) => row.getAttribute('data-state'))).toEqual(['failed', 'ok']);
    expect(rows.map((row) => textOf(row.querySelector('.job-state')))).toEqual(['Failed', '']);
    expect(element.querySelector('[data-testid="job-list"] i')).toBeNull();
    expect(element.querySelector('[data-testid="public-copy-note"]')).toBeNull();
  });

  it('shows the live rate the map shows while live.json is fresh', async () => {
    const latest: LiveActivityFile = {
      current_minute: {
        candidate_certificates: 1,
        certificates: 400,
        minute_start: '2026-12-09T05:09:00Z',
      },
      finished_minutes: [
        { candidate_certificates: 2, certificates: 13_000, minute_start: '2026-12-09T05:07:00Z' },
        { candidate_certificates: 3, certificates: 15_000, minute_start: '2026-12-09T05:08:00Z' },
      ],
      generated_at: '2026-12-09T05:09:30Z',
      newest_sightings: [],
      schema_version: 1,
    };
    const element = await render(of(HEALTH), '2026-12-09T05:10:00Z', latest);

    expect(textOf(element.querySelector('[data-testid="stream-rate"]'))).toBe('14,000 a minute');
    expect(badgeOf(element, 'stream-title')).toBe('Live');
    expect(textOf(element.querySelector('[data-testid="stream-line"]'))).toBe(
      'Average of the last 2 minutes',
    );
  });

  it('calls the stream disconnected and the data late after an hour', async () => {
    const quiet: PipelineHealthFile = {
      ...HEALTH,
      certificate_stream: {
        bandwidth_mbps: null,
        certificates_per_minute: null,
        connected: false,
        last_certificate_at: null,
      },
      jobs: [buildJob('score_candidates', 'ok', null)],
    };
    const element = await render(of(quiet), '2026-12-09T06:30:00Z');

    expect(textOf(element.querySelector('[data-testid="stream-rate"]'))).toBe('No rate yet');
    expect(badgeOf(element, 'stream-title')).toBe('Disconnected');
    expect(textOf(element.querySelector('section[aria-labelledby="stream-title"]'))).toContain(
      'No certificate read yet',
    );
    expect(badgeOf(element, 'update-title')).toBe('Late');
    expect(badgeOf(element, 'jobs-title')).toBe('1 of 1 OK');
  });

  it('shows the memory in use of the machine’s total, and the machine’s name', async () => {
    const withDevice: PipelineHealthFile = {
      ...HEALTH,
      device: {
        name: 'Example board',
        memory_total_bytes: 8_000_000_000,
        memory_used_bytes: 5_200_000_000,
      },
    };
    const element = await render(of(withDevice));

    expect(
      [...element.querySelectorAll('[data-testid="status-card"] h2')].map((heading) =>
        textOf(heading),
      ),
    ).toEqual(['Certificates', 'Last update', 'Memory', 'Jobs']);
    expect(textOf(element.querySelector('[data-testid="memory-used"]'))).toBe('5.2 GB of 8.0 GB');
    expect(textOf(element.querySelector('[data-testid="memory-share"]'))).toBe('65% in use');
    expect(element.querySelector('[role="meter"]')?.getAttribute('aria-valuenow')).toBe('65');
    expect(textOf(element.querySelector('[data-testid="device-name"]'))).toBe('Example board');
  });

  it('says nothing about what the public copy leaves out', async () => {
    const publicCopy: PipelineHealthFile = {
      ...HEALTH,
      is_public_copy: true,
      jobs: [buildJob('score_candidates', 'ok', null), buildJob('fetch-feeds', 'failed', null)],
      storage: null,
    };
    const element = await render(of(publicCopy));

    expect(element.textContent).not.toContain('public copy');
    expect(element.querySelector('[data-testid="memory-used"]')).toBeNull();
    expect(element.querySelectorAll('[data-testid="status-card"]')).toHaveLength(3);
  });

  it('shows the unavailable state when pipeline health cannot be loaded', async () => {
    const element = await render(unavailable('pipeline-health.json'));

    expect(element.querySelector('[data-testid="job-list"]')).toBeNull();
    expect(element.querySelector('[data-testid="load-error"]')?.textContent).toContain(
      'pipeline-health.json could not be loaded.',
    );
    expect(element.textContent).toContain('Data unavailable');
  });
});
