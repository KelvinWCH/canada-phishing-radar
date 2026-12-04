import { signal } from '@angular/core';
import type { ComponentFixture } from '@angular/core/testing';
import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { NEVER, of } from 'rxjs';
import { App } from './app';
import { routes } from './app.routes';
import type { SiteManifest } from './shared/models/site-data.models';
import { MotionPreference } from './shared/motion/motion-preference.service';
import { Clock } from './shared/services/clock.service';
import { SiteDataLoader } from './shared/services/site-data-loader.service';
import { ThemeSwitcher } from './shared/theme/theme-switcher.service';

const MANIFEST: SiteManifest = {
  schema_version: 1,
  generated_at: '2026-12-09T05:00:00Z',
  dataset_kind: 'synthetic-demo',
  pipeline_version: '0.1.0',
  model_version: 'risk-model-test',
  files: [],
  sources: [],
};

async function render(): Promise<ComponentFixture<App>> {
  TestBed.configureTestingModule({
    providers: [
      provideRouter(routes),
      {
        provide: SiteDataLoader,
        useValue: {
          loadManifest: () => of(MANIFEST),
          loadBrands: () => NEVER,
          loadCampaigns: () => NEVER,
          loadCandidates: () => NEVER,
        },
      },
      { provide: Clock, useValue: { now: () => '2026-12-09T05:10:00Z' } },
      { provide: MotionPreference, useValue: { isReduced: () => true } },
      {
        provide: ThemeSwitcher,
        useValue: { mode: signal('light').asReadonly(), toggle: (): void => undefined },
      },
    ],
  });
  const fixture = TestBed.createComponent(App);
  await fixture.whenStable();
  return fixture;
}

describe('App', { timeout: 30_000 }, () => {
  let hasFontApi = true;

  beforeAll(() => {
    hasFontApi = 'fonts' in document;
    if (!hasFontApi) {
      Object.defineProperty(document, 'fonts', {
        configurable: true,
        value: { ready: Promise.resolve() },
      });
    }
  });

  afterAll(() => {
    if (!hasFontApi) {
      Reflect.deleteProperty(document, 'fonts');
    }
  });

  it('shows the wordmark, the three pages, the source code, its author and the publish time', async () => {
    const fixture = await render();
    const element = fixture.nativeElement as HTMLElement;

    const wordmark = element.querySelector('a.wordmark');
    expect(wordmark?.getAttribute('href')).toBe('/');
    expect(wordmark?.textContent).toContain('Phishing Radar');
    expect(
      [...element.querySelectorAll('nav[aria-label="Main"] a')].map((link) =>
        link.getAttribute('href'),
      ),
    ).toEqual(['/', '/how-it-works', '/model']);
    const headerLinks = [...element.querySelectorAll('.header-tools a[href]')].map((link) =>
      link.getAttribute('href'),
    );
    expect(headerLinks).toEqual([
      '/about',
      'https://github.com/KelvinWCH/canada-phishing-radar',
      'https://github.com/KelvinWCH',
    ]);
    expect(element.querySelector('[data-testid="author"]')?.textContent).toContain('Kelvin C.');
    expect(element.querySelector('[data-testid="repository-link"] a')?.textContent).toContain(
      'Source code',
    );
    expect(element.querySelector('[data-testid="credit"]')?.textContent).toContain('Kelvin C.');
    expect(element.querySelector('[data-testid="palette-button"]')).toBeNull();
    expect(element.querySelector('[data-testid="data-status"]')?.textContent).toContain(
      'Updated 10 min ago',
    );
  });

  it('moves focus to the main content from the skip link', async () => {
    const fixture = await render();
    const element = fixture.nativeElement as HTMLElement;
    const skipLink = [...element.querySelectorAll('button')].find(
      (button) => button.textContent.trim() === 'Skip to content',
    );

    skipLink?.click();

    expect(skipLink).toBeDefined();
    expect(document.activeElement).toBe(element.querySelector('main#main'));
  });

  it('sends the retired pages to the map, and the old System page to About', () => {
    for (const path of ['overview', 'candidates', 'brands', 'brands/:id']) {
      expect(routes.find((route) => route.path === path)?.redirectTo).toBe('/');
    }
    expect(routes.find((route) => route.path === 'system')?.redirectTo).toBe('/about');
    expect(routes.find((route) => route.path === 'about')?.loadComponent).toBeDefined();
  });

  it('shows the not found page for an address outside the site', async () => {
    const fixture = await render();
    await TestBed.inject(Router).navigateByUrl('/no-such-page');
    await fixture.whenStable();
    const element = fixture.nativeElement as HTMLElement;

    expect(element.querySelector('main h1')?.textContent).toBe('Page not found');
    expect(document.title).toBe('Not found · Phishing Radar');
  });
});
