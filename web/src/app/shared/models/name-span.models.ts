/** Characters `start` to `end` (end excluded) of a name, counted in Unicode code points. */
export interface CodePointSpan {
  readonly start: number;
  readonly end: number;
}
