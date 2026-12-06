import {
  formatBytes,
  formatContribution,
  formatCount,
  formatDurationSeconds,
  formatExactCount,
  formatGigabytes,
  formatPercent,
  formatScore,
  formatScoreChange,
} from './number-format';

describe('number formats', () => {
  it('formats counts in full below ten thousand and compactly above', () => {
    expect(formatCount(9_999)).toBe('9,999');
    expect(formatCount(12_480_311)).toBe('12.5M');
  });

  it('formats exact counts in full, however large', () => {
    expect(formatExactCount(433_255)).toBe('433,255');
    expect(formatExactCount(0)).toBe('0');
  });

  it('formats scores with two decimals, or as many as asked for', () => {
    expect(formatScore(0.9)).toBe('0.90');
    expect(formatScore(0.75071, 4)).toBe('0.7507');
  });

  it('formats ratios as percentages', () => {
    expect(formatPercent(0.876)).toBe('88%');
  });

  it('signs contributions with a true minus', () => {
    expect(formatContribution(1.3)).toBe('+1.30');
    expect(formatContribution(-0.28)).toBe('−0.28');
  });

  it('signs score changes and says when one is too small to show', () => {
    expect(formatScoreChange(0.3149)).toBe('+0.31');
    expect(formatScoreChange(-0.02)).toBe('−0.02');
    expect(formatScoreChange(-0.004)).toBe('<0.01');
    expect(formatScoreChange(0)).toBe('0.00');
  });

  it('formats sizes and durations', () => {
    expect(formatBytes(1_843_220_480)).toBe('1.7 GB');
    expect(formatGigabytes(7_990_046_720)).toBe('8.0 GB');
    expect(formatGigabytes(5_214_031_872)).toBe('5.2 GB');
    expect(formatDurationSeconds(42)).toBe('42 s');
    expect(formatDurationSeconds(1.1)).toBe('1.1 s');
    expect(formatDurationSeconds(180)).toBe('3 min');
  });
});
