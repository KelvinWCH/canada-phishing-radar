import type { SharedEvidenceLink } from '../../shared/models/candidate-detail-view.models';
import type { SharedFact } from '../../shared/models/shared-evidence.models';

export interface EvidenceFactRow {
  readonly kind: EvidenceFactKind;
  readonly label: string;
  readonly icon: string;
  readonly value: string;
  readonly isValueSuspected: boolean;
  readonly detail: string | null;
  readonly shared: SharedEvidenceLink | null;
  readonly sharedFact: SharedFact | null;
}

export interface EvidenceFactsView {
  readonly rows: readonly EvidenceFactRow[];
  readonly missingText: string | null;
}

export type EvidenceFactKind =
  | 'registration'
  | 'certificate'
  | 'hosting'
  | 'page'
  | 'builder'
  | 'destination'
  | 'sightings'
  | 'reports';
