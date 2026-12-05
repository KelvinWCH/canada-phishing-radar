import type { Observable } from 'rxjs';
import type {
  BrandsFile,
  CampaignsFile,
  CandidateDetailsFile,
  CandidatesFile,
  CombinedScoreFile,
  GraphFile,
  ModelFile,
  ModelInsightsFile,
  OverviewFile,
  PipelineHealthFile,
  RegulatorWarningsFile,
  ReviewsFile,
  SiteManifest,
} from './site-data.models';
export interface SiteDataFiles {
  readonly manifest: Observable<SiteManifest>;
  readonly overview: Observable<OverviewFile>;
  readonly candidates: Observable<CandidatesFile>;
  readonly candidateDetailsByFileName: Map<string, Observable<CandidateDetailsFile | null>>;
  readonly campaigns: Observable<CampaignsFile>;
  readonly graph: Observable<GraphFile>;
  readonly brands: Observable<BrandsFile>;
  readonly regulatorWarnings: Observable<RegulatorWarningsFile>;
  readonly model: Observable<ModelFile | null>;
  readonly modelInsights: Observable<ModelInsightsFile | null>;
  readonly combinedScore: Observable<CombinedScoreFile | null>;
  readonly reviews: Observable<ReviewsFile | null>;
  readonly pipelineHealth: Observable<PipelineHealthFile>;
}

export type SiteDataFailure = 'unavailable' | 'invalid' | 'unsupported';
