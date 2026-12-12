import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import type { Observable } from 'rxjs';
import { NEVER, of, throwError } from 'rxjs';
import { Clock } from '../shared/services/clock.service';
import type { PipelineHealthFile, SiteManifest } from '../shared/models/site-data.models';
import { PROJECT_REPOSITORY_URL } from '../shared/constants/safe-link.constants';
import { SiteBuildSettings } from '../shared/services/site-build-settings.service';
import { SiteDataLoader } from '../shared/services/site-data-loader.service';
import { AboutPage } from './about-page';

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

interface BuildStamp {
  readonly buildId: string | null;
  readonly builtAt: string | null;
}

const STAMPED_BUILD: BuildStamp = { buildId: '4e9fae7', builtAt: '2026-12-13T18:04:05Z' };

async function render(
  manifest: Observable<SiteManifest>,
  shouldSettle = true,
  contact: string | null = null,
  stamp: BuildStamp = STAMPED_BUILD,
  health: Observable<PipelineHealthFile> = throwError(() => new Error('not under test')),
): Promise<HTMLElement> {
  TestBed.configureTestingModule({
    providers: [
      provideRouter([]),
      {
        provide: SiteDataLoader,
        useValue: {
          loadManifest: () => manifest,
          loadPipelineHealth: () => health,
          loadLiveActivity: () => NEVER,
        },
      },
      { provide: Clock, useValue: { now: () => '2026-12-09T05:10:00Z' } },
      { provide: SiteBuildSettings, useValue: { dataUrl: '/site-data/', contact, ...stamp } },
    ],
  });
  const fixture = TestBed.createComponent(AboutPage);
  fixture.detectChanges();
  if (shouldSettle) {
    await fixture.whenStable();
  }
  return fixture.nativeElement as HTMLElement;
}

describe('AboutPage', () => {
  it('credits the project, links its source code, and says every name is suspected', async () => {
    const element = await render(of(MANIFEST));

    expect(element.querySelector('h1')?.textContent).toBe('About');
    expect(element.querySelector('[data-testid="credits"] .credit-label')?.textContent).toBe(
      'Made by',
    );
    const repository = element.querySelector(
      `[data-testid="credits"] a[href="${PROJECT_REPOSITORY_URL}"]`,
    );
    expect(repository?.textContent).toContain('Source code on GitHub');
    expect(repository?.getAttribute('rel')).toBe('noopener noreferrer');
    expect(element.querySelector('[data-testid="suspected-notice"] strong')?.textContent).toBe(
      'Every name here is a suspicion.',
    );
  });

  it("lists the manifest's sources with their licenses, and the build", async () => {
    const element = await render(of(MANIFEST));
    const link = element.querySelector('.source-list a');

    expect(link?.textContent).toContain('Example feed');
    expect(link?.getAttribute('href')).toBe('https://feed.example.org/about');
    expect(link?.getAttribute('rel')).toBe('noopener noreferrer');
    expect(element.querySelector('.source-list')?.textContent).toContain('CC0 1.0');
    expect(element.querySelector('[data-testid="build-stamp"]')?.textContent.trim()).toBe(
      'Build 4e9fae7, published Dec 13, 2026, 18:04 UTC',
    );
  });

  it('shows no build line when the build was not stamped', async () => {
    const element = await render(of(MANIFEST), true, null, { buildId: null, builtAt: null });
    expect(element.querySelector('[data-testid="build-stamp"]')).toBeNull();
  });

  it('says the project is independent, and names no contact unless the build has one', async () => {
    const element = await render(of(MANIFEST));

    expect(element.querySelector('[data-testid="suspected-notice"]')?.textContent).toContain(
      'An independent site, not affiliated with any bank, broker, regulator or source named here',
    );
    expect(element.querySelector('[data-testid="corrections-contact"]')).toBeNull();
  });

  it('shows the corrections address as plain text, never as a link', async () => {
    const element = await render(of(MANIFEST), true, 'corrections@example.org');
    const contact = element.querySelector('[data-testid="corrections-contact"]');

    expect(contact?.textContent).toBe('corrections@example.org');
    expect(contact?.closest('a')).toBeNull();
    expect(element.querySelector('a[href^="mailto:"]')).toBeNull();
  });

  it('says how the jobs are doing above the status', async () => {
    const health: PipelineHealthFile = {
      certificate_stream: {
        bandwidth_mbps: null,
        certificates_per_minute: 900,
        connected: true,
        last_certificate_at: '2026-12-09T05:09:00Z',
      },
      generated_at: '2026-12-09T05:00:00Z',
      jobs: [
        {
          duration_seconds: 42,
          items: 120,
          last_finished_at: '2026-12-09T04:40:00Z',
          last_started_at: '2026-12-09T04:39:00Z',
          message: null,
          name: 'score_candidates',
          state: 'ok',
        },
      ],
      sandbox: {
        captures_24h: 0,
        enabled: false,
        preflight: { checked_at: null, checks: [], passed: false },
        reason: null,
      },
      storage: null,
      vpn: {
        checked_at: null,
        exit_city: null,
        exit_country: null,
        preflight: { checked_at: null, checks: [], passed: false },
        status: 'unknown',
      },
    };
    const element = await render(of(MANIFEST), true, null, STAMPED_BUILD, of(health));
    const summary = element.querySelector('[data-testid="system-summary"]');

    expect(summary?.querySelector('strong')?.textContent).toBe('The one job is healthy.');
    expect(summary?.querySelector('span')?.textContent.trim()).toBe('Checked 10 min ago.');
  });

  it('says the sources are loading until the manifest arrives', async () => {
    const element = await render(NEVER, false);
    expect(element.querySelector('.source-list')).toBeNull();
    expect(element.textContent).toContain('Loading sources');
  });
});
