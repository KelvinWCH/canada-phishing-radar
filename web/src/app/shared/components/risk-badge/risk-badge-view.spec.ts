import { describe, expect, it } from 'vitest';
import type { RiskLevel } from '../../models/site-data.models';
import { describeRiskBadge } from './risk-badge-view';

const LEVELS: readonly RiskLevel[] = ['high', 'medium', 'low'];

describe('describeRiskBadge', () => {
  it('calls a candidate’s level suspected, in the tooltip and for screen readers', () => {
    expect(describeRiskBadge('medium', true)).toEqual({
      label: 'Medium',
      title: 'Suspected · Medium risk',
      hiddenSuffix: ' risk, suspected',
    });
  });

  it('gives a what-if level as the model’s level only, never a verdict on the name', () => {
    expect(describeRiskBadge('low', false)).toEqual({
      label: 'Low',
      title: 'Model’s level · Low risk',
      hiddenSuffix: ' risk, the model’s level only',
    });
    for (const level of LEVELS) {
      const text = describeRiskBadge(level, false);
      expect(`${text.title} ${text.label}${text.hiddenSuffix}`).not.toMatch(
        /suspected|safe|legitimate|confirmed|malicious/i,
      );
    }
  });
});
