import { buildCandidateDetailRecord } from '../testing/candidate-records';
import { buildNameVariantRows } from './name-variants-view';

describe('buildNameVariantRows', () => {
  it('lists each edit with its score, level and change from the candidate’s score', () => {
    const rows = buildNameVariantRows(buildCandidateDetailRecord().name_variants ?? [], 0.72);
    expect(rows.map((row) => [row.editLabel, row.displayDomainName, row.scoreText])).toEqual([
      ['Without phishing words', 'polarpay[.]example', '0.41'],
      ['Without digits and hyphens', 'polarpaylogin[.]example', '0.66'],
      ['Ending in .com', 'polarpay-login[.]com', '0.70'],
      ['Without the brand word', 'login[.]example', '0.08'],
    ]);
    expect(rows.map((row) => [row.riskLevel, row.changeText])).toEqual([
      ['low', '−0.31'],
      ['medium', '−0.06'],
      ['medium', '−0.02'],
      ['low', '−0.64'],
    ]);
  });

  it('signs a higher score with a plus', () => {
    const [row] = buildNameVariantRows(
      [
        {
          edit_kind: 'dot_com',
          display_domain_name: 'polarpay-login[.]com',
          risk_score: 0.91,
          risk_level: 'high',
        },
      ],
      0.72,
    );
    expect(row?.changeText).toBe('+0.19');
  });
});
