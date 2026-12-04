import type { RiskLevel } from '../../models/site-data.models';
import type { RiskBadgeText } from '../../models/risk-badge-view.models';
import { RISK_LEVEL_LABELS } from '../../constants/contract-labels.constants';

/** The words around a risk level. */
export function describeRiskBadge(level: RiskLevel, isSuspected: boolean): RiskBadgeText {
  const label = RISK_LEVEL_LABELS[level];
  return isSuspected
    ? { label, title: `Suspected · ${label} risk`, hiddenSuffix: ' risk, suspected' }
    : {
        label,
        title: `Model’s level · ${label} risk`,
        hiddenSuffix: ' risk, the model’s level only',
      };
}
