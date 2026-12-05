import type { NameEditKind, RiskLevel } from './site-data.models';
export interface NameVariantRow {
  readonly editKind: NameEditKind;
  readonly editLabel: string;
  readonly displayDomainName: string;
  readonly scoreText: string;
  readonly riskLevel: RiskLevel;
  readonly changeText: string;
}
