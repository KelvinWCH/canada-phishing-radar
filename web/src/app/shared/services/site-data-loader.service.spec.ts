import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { firstValueFrom } from 'rxjs';
import type { SiteManifest } from '../models/site-data.models';
import { buildCandidateDetailRecord } from '../testing/candidate-records';
import { buildCombinedScoreFile } from '../testing/combined-score-files';
import { buildModelInsightsFile } from '../testing/model-page-files';
import { buildReviewsFile, buildReviewsFineTuning } from '../testing/reviews-files';
import { SiteBuildSettings } from './site-build-settings.service';
import { SiteDataError, SiteDataLoader } from './site-data-loader.service';

const MANIFEST: SiteManifest = {
  schema_version: 1,
  generated_at: '2026-12-09T05:00:00Z',
  dataset_kind: 'synthetic-demo',
  pipeline_version: '0.1.0',
  model_version: 'untrained',
  files: ['regulator-warnings.json'],
  sources: [],
};

describe('SiteDataLoader', () => {
  let loader: SiteDataLoader;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    loader = TestBed.inject(SiteDataLoader);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    http.verify();
  });

  it('loads a listed file after the manifest', async () => {
    const warnings = firstValueFrom(loader.loadRegulatorWarnings());
    http.expectOne('/site-data/manifest.json').flush(MANIFEST);
    http.expectOne('/site-data/regulator-warnings.json').flush({
      generated_at: '2026-12-09T05:00:00Z',
      warnings: [],
    });
    await expect(warnings).resolves.toEqual({ generated_at: '2026-12-09T05:00:00Z', warnings: [] });
  });

  it('returns null for the model while the manifest does not list it', async () => {
    const model = firstValueFrom(loader.loadModel());
    http.expectOne('/site-data/manifest.json').flush(MANIFEST);
    await expect(model).resolves.toBeNull();
  });

  it('returns null for the candidate details while the manifest does not list them', async () => {
    const details = firstValueFrom(loader.loadCandidateDetails('0123456789ab'));
    http.expectOne('/site-data/manifest.json').flush(MANIFEST);
    await expect(details).resolves.toBeNull();
  });

  it('loads and checks the details file for the candidate when the manifest lists it', async () => {
    const details = firstValueFrom(loader.loadCandidateDetails('0123456789ab'));
    http
      .expectOne('/site-data/manifest.json')
      .flush({ ...MANIFEST, files: ['candidate-details-a.json', 'candidate-details-b.json'] });
    const file = {
      generated_at: '2026-12-09T05:00:00Z',
      candidates: [buildCandidateDetailRecord()],
    };
    http.expectOne('/site-data/candidate-details-a.json').flush(file);
    await expect(details).resolves.toEqual(file);
  });

  it("fetches only the details file for the id's first hex digit, once for its candidates", async () => {
    const firstDetails = firstValueFrom(loader.loadCandidateDetails('f00000000001'));
    http.expectOne('/site-data/manifest.json').flush({
      ...MANIFEST,
      files: ['candidate-details-a.json', 'candidate-details-o.json', 'candidate-details-p.json'],
    });
    const file = {
      generated_at: '2026-12-09T05:00:00Z',
      candidates: [buildCandidateDetailRecord({ candidate_id: 'f00000000001' })],
    };
    http.expectOne('/site-data/candidate-details-p.json').flush(file);
    await expect(firstDetails).resolves.toEqual(file);
    await expect(firstValueFrom(loader.loadCandidateDetails('f00000000002'))).resolves.toEqual(
      file,
    );
  });

  it('asks for no file for a value that is not a candidate id', async () => {
    await expect(firstValueFrom(loader.loadCandidateDetails('login.example.test'))).resolves.toBe(
      null,
    );
  });

  it('reports candidate details that break the contract as invalid', async () => {
    const details = firstValueFrom(loader.loadCandidateDetails('0123456789ab'));
    http
      .expectOne('/site-data/manifest.json')
      .flush({ ...MANIFEST, files: ['candidate-details-a.json'] });
    http.expectOne('/site-data/candidate-details-a.json').flush({
      generated_at: '2026-12-09T05:00:00Z',
      candidates: [{ ...buildCandidateDetailRecord(), surprise: true }],
    });
    await expect(details).rejects.toMatchObject({
      fileName: 'candidate-details-a.json',
      failure: 'invalid',
    });
  });

  it('returns null for the model insights while the manifest does not list them', async () => {
    const insights = firstValueFrom(loader.loadModelInsights());
    http.expectOne('/site-data/manifest.json').flush(MANIFEST);
    await expect(insights).resolves.toBeNull();
  });

  it('returns null for the combined score while the manifest does not list it', async () => {
    const combinedScore = firstValueFrom(loader.loadCombinedScore());
    http.expectOne('/site-data/manifest.json').flush(MANIFEST);
    await expect(combinedScore).resolves.toBeNull();
  });

  it('loads and checks the combined score when the manifest lists it', async () => {
    const combinedScore = firstValueFrom(loader.loadCombinedScore());
    http
      .expectOne('/site-data/manifest.json')
      .flush({ ...MANIFEST, files: ['combined-score.json'] });
    const file = buildCombinedScoreFile();
    http.expectOne('/site-data/combined-score.json').flush(file);
    await expect(combinedScore).resolves.toEqual(file);
  });

  it('reports a combined score that breaks the contract as invalid', async () => {
    const combinedScore = firstValueFrom(loader.loadCombinedScore());
    http
      .expectOne('/site-data/manifest.json')
      .flush({ ...MANIFEST, files: ['combined-score.json'] });
    http
      .expectOne('/site-data/combined-score.json')
      .flush({ ...buildCombinedScoreFile(), signals: [] });
    await expect(combinedScore).rejects.toMatchObject({
      fileName: 'combined-score.json',
      failure: 'invalid',
    });
  });

  it('returns null for the reviews while the manifest does not list them', async () => {
    const reviews = firstValueFrom(loader.loadReviews());
    http.expectOne('/site-data/manifest.json').flush(MANIFEST);
    await expect(reviews).resolves.toBeNull();
  });

  it('loads and checks the reviews when the manifest lists them', async () => {
    const reviews = firstValueFrom(loader.loadReviews());
    http.expectOne('/site-data/manifest.json').flush({ ...MANIFEST, files: ['reviews.json'] });
    const file = buildReviewsFile({ fine_tuning: buildReviewsFineTuning() });
    http.expectOne('/site-data/reviews.json').flush(file);
    await expect(reviews).resolves.toEqual(file);
  });

  it('reports reviews that break the contract as invalid', async () => {
    const reviews = firstValueFrom(loader.loadReviews());
    http.expectOne('/site-data/manifest.json').flush({ ...MANIFEST, files: ['reviews.json'] });
    http.expectOne('/site-data/reviews.json').flush({ ...buildReviewsFile(), days: [] });
    await expect(reviews).rejects.toMatchObject({ fileName: 'reviews.json', failure: 'invalid' });
  });

  it('loads and checks the model insights when the manifest lists them', async () => {
    const insights = firstValueFrom(loader.loadModelInsights());
    http
      .expectOne('/site-data/manifest.json')
      .flush({ ...MANIFEST, files: ['model-insights.json'] });
    const file = buildModelInsightsFile();
    http.expectOne('/site-data/model-insights.json').flush(file);
    await expect(insights).resolves.toEqual(file);
  });

  it('reports model insights that break the contract as invalid', async () => {
    const insights = firstValueFrom(loader.loadModelInsights());
    http
      .expectOne('/site-data/manifest.json')
      .flush({ ...MANIFEST, files: ['model-insights.json'] });
    const file = buildModelInsightsFile();
    http
      .expectOne('/site-data/model-insights.json')
      .flush({ ...file, live: { ...file.live, histogram: [] } });
    await expect(insights).rejects.toMatchObject({
      fileName: 'model-insights.json',
      failure: 'invalid',
    });
  });

  it('reports a file the manifest does not list as unavailable', async () => {
    const overview = firstValueFrom(loader.loadOverview());
    http.expectOne('/site-data/manifest.json').flush(MANIFEST);
    await expect(overview).rejects.toMatchObject({
      fileName: 'overview.json',
      failure: 'unavailable',
    });
  });

  it('refuses a manifest with another schema version', async () => {
    const manifest = firstValueFrom(loader.loadManifest());
    http.expectOne('/site-data/manifest.json').flush({ ...MANIFEST, schema_version: 2 });
    await expect(manifest).rejects.toBeInstanceOf(SiteDataError);
    await expect(manifest).rejects.toMatchObject({ failure: 'unsupported' });
  });

  it('reports a file that breaks the contract as invalid', async () => {
    const warnings = firstValueFrom(loader.loadRegulatorWarnings());
    http.expectOne('/site-data/manifest.json').flush(MANIFEST);
    http
      .expectOne('/site-data/regulator-warnings.json')
      .flush({ generated_at: 'yesterday', warnings: [] });
    await expect(warnings).rejects.toMatchObject({ failure: 'invalid' });
  });

  it('keeps its files while the published data is the same', async () => {
    const first = firstValueFrom(loader.loadManifest());
    http.expectOne('/site-data/manifest.json').flush(MANIFEST);
    await first;
    const check = firstValueFrom(loader.checkForNewData());
    http.expectOne('/site-data/manifest.json').flush(MANIFEST);
    await expect(check).resolves.toBe(false);
    await expect(firstValueFrom(loader.loadManifest())).resolves.toEqual(MANIFEST);
  });

  it('drops its files when newer data is published, so the next load fetches it', async () => {
    const first = firstValueFrom(loader.loadManifest());
    http.expectOne('/site-data/manifest.json').flush(MANIFEST);
    await first;
    const newer = { ...MANIFEST, generated_at: '2026-12-09T06:00:00Z' };
    const check = firstValueFrom(loader.checkForNewData());
    http.expectOne('/site-data/manifest.json').flush(newer);
    await expect(check).resolves.toBe(true);
    const reloaded = firstValueFrom(loader.loadManifest());
    http.expectOne('/site-data/manifest.json').flush(newer);
    await expect(reloaded).resolves.toEqual(newer);
  });

  it('reports HTTP errors as unavailable', async () => {
    const manifest = firstValueFrom(loader.loadManifest());
    http
      .expectOne('/site-data/manifest.json')
      .flush('gone', { status: 503, statusText: 'Unavailable' });
    await expect(manifest).rejects.toMatchObject({ failure: 'unavailable' });
  });
});

describe('SiteDataLoader in the public build', () => {
  it('fetches every file from the build’s data address', async () => {
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        {
          provide: SiteBuildSettings,
          useValue: { dataUrl: 'https://data.example.org/', contact: null },
        },
      ],
    });
    const loader = TestBed.inject(SiteDataLoader);
    const http = TestBed.inject(HttpTestingController);
    const warnings = firstValueFrom(loader.loadRegulatorWarnings());
    http.expectOne('https://data.example.org/manifest.json').flush(MANIFEST);
    http.expectOne('https://data.example.org/regulator-warnings.json').flush({
      generated_at: '2026-12-09T05:00:00Z',
      warnings: [],
    });
    await expect(warnings).resolves.toEqual({ generated_at: '2026-12-09T05:00:00Z', warnings: [] });
    http.verify();
  });
});
