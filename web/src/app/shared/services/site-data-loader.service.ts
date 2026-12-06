import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import type { Observable } from 'rxjs';
import { catchError, defer, map, of, shareReplay, switchMap, take, tap, throwError } from 'rxjs';
import type { z } from 'zod';
import type {
  BrandsFile,
  CampaignsFile,
  CandidateDetailsFile,
  CandidatesFile,
  CombinedScoreFile,
  GraphFile,
  LiveActivityFile,
  ModelFile,
  ModelInsightsFile,
  OverviewFile,
  PipelineHealthFile,
  RegulatorWarningsFile,
  ReviewsFile,
  SiteManifest,
} from '../models/site-data.models';
import {
  brandsFileSchema,
  campaignsFileSchema,
  candidateDetailsFileSchema,
  candidatesFileSchema,
  combinedScoreFileSchema,
  graphFileSchema,
  liveActivityFileSchema,
  modelFileSchema,
  modelInsightsFileSchema,
  overviewFileSchema,
  pipelineHealthFileSchema,
  regulatorWarningsFileSchema,
  reviewsFileSchema,
  siteManifestSchema,
} from './site-data-schemas';
import type { SiteDataFailure, SiteDataFiles } from '../models/site-data-loader.models';
import { candidateDetailsFileName } from '../formats/candidate-id';
import {
  LIVE_ACTIVITY_FILE_NAME,
  SUPPORTED_SCHEMA_VERSION,
} from '../constants/site-data-loader.constants';
import { SiteBuildSettings } from './site-build-settings.service';

/** A site data file that could not be loaded, or did not match the contract. */
export class SiteDataError extends Error {
  constructor(
    readonly fileName: string,
    readonly failure: SiteDataFailure,
    message: string,
  ) {
    super(message);
    this.name = 'SiteDataError';
  }
}

/** Loads each file at most once per published dataset, after the manifest has been checked. */
@Injectable({ providedIn: 'root' })
export class SiteDataLoader {
  private readonly http = inject(HttpClient);
  private readonly dataUrl = inject(SiteBuildSettings).dataUrl;

  private files = this.createFiles();

  loadManifest(): Observable<SiteManifest> {
    return this.files.manifest;
  }

  loadOverview(): Observable<OverviewFile> {
    return this.files.overview;
  }

  loadCandidates(): Observable<CandidatesFile> {
    return this.files.candidates;
  }

  loadCandidateDetails(
    candidateId: string | null | undefined,
  ): Observable<CandidateDetailsFile | null> {
    const fileName = candidateDetailsFileName(candidateId);
    if (fileName === null) {
      return of(null);
    }
    const files = this.files;
    let details = files.candidateDetailsByFileName.get(fileName);
    if (details === undefined) {
      details = this.loadIfListed(files.manifest, fileName, candidateDetailsFileSchema);
      files.candidateDetailsByFileName.set(fileName, details);
    }
    return details;
  }

  loadCampaigns(): Observable<CampaignsFile> {
    return this.files.campaigns;
  }

  loadGraph(): Observable<GraphFile> {
    return this.files.graph;
  }

  loadBrands(): Observable<BrandsFile> {
    return this.files.brands;
  }

  loadRegulatorWarnings(): Observable<RegulatorWarningsFile> {
    return this.files.regulatorWarnings;
  }

  loadModel(): Observable<ModelFile | null> {
    return this.files.model;
  }

  loadModelInsights(): Observable<ModelInsightsFile | null> {
    return this.files.modelInsights;
  }

  loadReviews(): Observable<ReviewsFile | null> {
    return this.files.reviews;
  }

  loadCombinedScore(): Observable<CombinedScoreFile | null> {
    return this.files.combinedScore;
  }

  loadPipelineHealth(): Observable<PipelineHealthFile> {
    return this.files.pipelineHealth;
  }

  loadLiveActivity(): Observable<LiveActivityFile | null> {
    return this.files.manifest.pipe(
      take(1),
      switchMap((manifest) =>
        manifest.files.includes(LIVE_ACTIVITY_FILE_NAME)
          ? this.fetchJson(LIVE_ACTIVITY_FILE_NAME).pipe(
              map((raw) => this.parse(LIVE_ACTIVITY_FILE_NAME, liveActivityFileSchema, raw)),
            )
          : of(null),
      ),
    );
  }

  checkForNewData(): Observable<boolean> {
    const current = this.files.manifest;
    return this.fetchJson('manifest.json').pipe(
      map((raw) => this.parseManifest(raw)),
      switchMap((fresh) =>
        current.pipe(
          catchError(() => of(null)),
          take(1),
          map((known) => known?.generated_at !== fresh.generated_at),
        ),
      ),
      tap((hasNewData) => {
        if (hasNewData) {
          this.files = this.createFiles();
        }
      }),
    );
  }

  private createFiles(): SiteDataFiles {
    const manifest = this.cache(
      defer(() => this.fetchJson('manifest.json')).pipe(map((raw) => this.parseManifest(raw))),
    );
    return {
      manifest,
      overview: this.loadListed(manifest, 'overview.json', overviewFileSchema),
      candidates: this.loadListed(manifest, 'candidates.json', candidatesFileSchema),
      candidateDetailsByFileName: new Map(),
      campaigns: this.loadListed(manifest, 'campaigns.json', campaignsFileSchema),
      graph: this.loadListed(manifest, 'graph.json', graphFileSchema),
      brands: this.loadListed(manifest, 'brands.json', brandsFileSchema),
      regulatorWarnings: this.loadListed(
        manifest,
        'regulator-warnings.json',
        regulatorWarningsFileSchema,
      ),
      model: this.loadIfListed(manifest, 'model.json', modelFileSchema),
      modelInsights: this.loadIfListed(manifest, 'model-insights.json', modelInsightsFileSchema),
      combinedScore: this.loadIfListed(manifest, 'combined-score.json', combinedScoreFileSchema),
      reviews: this.loadIfListed(manifest, 'reviews.json', reviewsFileSchema),
      pipelineHealth: this.loadListed(manifest, 'pipeline-health.json', pipelineHealthFileSchema),
    };
  }

  private loadListed<T>(
    manifest$: Observable<SiteManifest>,
    fileName: string,
    schema: z.ZodType<T>,
  ): Observable<T> {
    return this.cache(
      defer(() => manifest$).pipe(
        switchMap((manifest) => {
          if (!manifest.files.includes(fileName)) {
            return throwError(
              () => new SiteDataError(fileName, 'unavailable', `${fileName} is not published yet.`),
            );
          }
          return this.fetchJson(fileName);
        }),
        map((raw) => this.parse(fileName, schema, raw)),
      ),
    );
  }

  private loadIfListed<T>(
    manifest$: Observable<SiteManifest>,
    fileName: string,
    schema: z.ZodType<T>,
  ): Observable<T | null> {
    return this.cache(
      defer(() => manifest$).pipe(
        switchMap((manifest) =>
          manifest.files.includes(fileName)
            ? this.fetchJson(fileName).pipe(map((raw) => this.parse(fileName, schema, raw)))
            : of(null),
        ),
      ),
    );
  }

  private parseManifest(raw: unknown): SiteManifest {
    const version =
      typeof raw === 'object' && raw !== null && 'schema_version' in raw
        ? raw.schema_version
        : undefined;
    if (version !== SUPPORTED_SCHEMA_VERSION) {
      throw new SiteDataError(
        'manifest.json',
        'unsupported',
        `Data schema ${String(version)} is not supported by this site (expects ${SUPPORTED_SCHEMA_VERSION.toString()}).`,
      );
    }
    return this.parse('manifest.json', siteManifestSchema, raw);
  }

  private parse<T>(fileName: string, schema: z.ZodType<T>, raw: unknown): T {
    const result = schema.safeParse(raw);
    if (!result.success) {
      const issue = result.error.issues[0];
      const where = issue ? issue.path.join('.') : '';
      throw new SiteDataError(
        fileName,
        'invalid',
        `${fileName} does not match the data contract${where ? ` at ${where}` : ''}.`,
      );
    }
    return result.data;
  }

  private fetchJson(fileName: string): Observable<unknown> {
    return this.http.get<unknown>(`${this.dataUrl}${fileName}`, { cache: 'no-cache' }).pipe(
      catchError((error: unknown) => {
        const status =
          error instanceof HttpErrorResponse ? ` (HTTP ${error.status.toString()})` : '';
        return throwError(
          () =>
            new SiteDataError(fileName, 'unavailable', `${fileName} could not be loaded${status}.`),
        );
      }),
    );
  }

  private cache<T>(source: Observable<T>): Observable<T> {
    return source.pipe(shareReplay({ bufferSize: 1, refCount: false }));
  }
}
