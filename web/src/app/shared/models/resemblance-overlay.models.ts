/** One part of the screenshot on the resemblance map. */
export interface ResemblanceCell {
  readonly index: number;
  readonly step: ResemblanceStep;
  readonly description: string;
}

export type ResemblanceStep = 0 | 1 | 2 | 3 | 4;
