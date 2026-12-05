import type { RiskLevel, SignalKind } from './site-data.models';
/** One signal two or more of the table's names share: a column of the table, or listed after it. */
export interface TieTableSignal {
  readonly id: string;
  readonly number: number | null;
  readonly label: string;
  readonly value: string;
  readonly signalKind: SignalKind | null;
  readonly memberCount: number;
  readonly isFocus: boolean;
}

/** A row of the table: one name, and which of the table's signals it shares. */
export interface TieTableName {
  readonly id: string;
  readonly label: string;
  readonly riskLevel: RiskLevel | null;
  readonly riskScore: number | null;
  readonly shares: readonly boolean[];
  readonly shareCount: number;
  readonly isFocus: boolean;
  readonly startsGroup: boolean;
}

export interface TieTable {
  readonly focusId: string;
  readonly names: readonly TieTableName[];
  readonly signals: readonly TieTableSignal[];
  readonly moreSignals: readonly TieTableSignal[];
  readonly nameCount: number;
  readonly signalCount: number;
  readonly groupCount: number;
  readonly brandNames: readonly string[];
}

export type UngroupedName = Omit<TieTableName, 'startsGroup'>;
