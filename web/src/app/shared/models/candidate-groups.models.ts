import type { CandidateRecord } from './site-data.models';
export interface CandidateGroup {
  readonly key: string;
  readonly lead: CandidateRecord;
  readonly others: readonly CandidateRecord[];
}
