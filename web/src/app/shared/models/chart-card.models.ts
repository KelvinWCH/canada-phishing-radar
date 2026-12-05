import type { CandidateQuery } from './candidate-query.models';
/** The table view of a chart: the accessible twin that shows every value as text. */
export interface ChartTable {
  readonly columns: readonly string[];
  readonly rows: readonly (readonly (string | number)[])[];
  readonly numericColumns?: readonly number[];
  readonly rowQueries?: readonly (CandidateQuery | null)[];
}
