import type { LiveActivityFile } from './site-data.models';
/** What the polls have found since watching began. */
export interface LivePollState {
  readonly latest: LiveActivityFile | null;
  readonly previous: LiveActivityFile | null;
  readonly hasPolled: boolean;
}
