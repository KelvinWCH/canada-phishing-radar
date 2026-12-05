import type { CodePointSpan } from './name-span.models';

/** The parts of a name one score reason reads, in code points of the name as shown (defanged). */
export interface ReasonMark {
  readonly key: string;
  readonly tone: MarkTone;
  readonly spans: readonly CodePointSpan[];
}

/** Everything to mark on one name; every position counts code points of the defanged name. */
export interface NameMarks {
  readonly reasons: readonly ReasonMark[];
  readonly changedSpans: readonly CodePointSpan[];
  readonly omissionPositions: readonly number[];
}

/** A piece of plain text with what is marked on it. */
export interface MarkedPiece {
  readonly text: string;
  readonly isNonAscii: boolean;
  readonly hasBreakAfter: boolean;
  readonly isChanged: boolean;
  readonly hasOmissionBefore: boolean;
  readonly hasOmissionAfter: boolean;
  readonly reasonKeys: readonly string[];
}

/** Consecutive pieces under one reason's underline, or unmarked. */
export interface MarkedRun {
  readonly reasonKey: string | null;
  readonly tone: MarkTone | null;
  readonly pieces: readonly MarkedPiece[];
}

export interface CharacterMarks {
  readonly isNonAscii: boolean;
  readonly isChanged: boolean;
  readonly owner: ReasonMark | null;
  readonly reasonKeys: readonly string[];
}

export type MarkTone = 'raises' | 'lowers';
