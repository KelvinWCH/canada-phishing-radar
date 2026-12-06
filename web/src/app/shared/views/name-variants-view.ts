import type { NameVariantRecord } from '../models/site-data.models';
import { formatScore, formatScoreChange } from '../formats/number-format';
import type { NameVariantRow } from '../models/name-variants-view.models';
import { NAME_EDIT_KIND_LABELS } from '../constants/contract-labels.constants';

/** The variants in the order the publisher gives them (the edit kinds' order). */
export function buildNameVariantRows(
  variants: readonly NameVariantRecord[],
  candidateScore: number,
): NameVariantRow[] {
  return variants.map((variant) => ({
    editKind: variant.edit_kind,
    editLabel: NAME_EDIT_KIND_LABELS[variant.edit_kind],
    displayDomainName: variant.display_domain_name,
    scoreText: formatScore(variant.risk_score),
    riskLevel: variant.risk_level,
    changeText: formatScoreChange(variant.risk_score - candidateScore),
  }));
}
