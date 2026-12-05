import type { NameMarks } from './name-marks.models';
export interface AnnotatedName {
  readonly marks: NameMarks;
  readonly comparedDomainName: string | null;
  readonly hasReasonMarks: boolean;
  readonly hasChanges: boolean;
  readonly hasOmissions: boolean;
}
