import { describe, expect, it } from 'vitest';
import { dotMeterKey, filledDotCount } from './dot-meter';

describe('filledDotCount', () => {
  it('fills the nearest number of dots for a share', () => {
    expect(filledDotCount(0.538, 20)).toBe(11);
    expect(filledDotCount(0.462, 20)).toBe(9);
    expect(filledDotCount(0.988, 20)).toBe(20);
    expect(filledDotCount(0.34, 10)).toBe(3);
  });

  it('leaves a sliver empty rather than overstate it, and never overfills', () => {
    expect(filledDotCount(0.012, 20)).toBe(0);
    expect(filledDotCount(1.2, 20)).toBe(20);
    expect(filledDotCount(-0.1, 20)).toBe(0);
  });

  it('fills nothing for a meter without dots or a share that is not a number', () => {
    expect(filledDotCount(0.5, 0)).toBe(0);
    expect(filledDotCount(Number.NaN, 10)).toBe(0);
  });
});

describe('dotMeterKey', () => {
  it('says what one dot stands for', () => {
    expect(dotMeterKey(20)).toBe('Each dot is 5%');
    expect(dotMeterKey(10)).toBe('Each dot is 10%');
    expect(dotMeterKey(8)).toBe('Each dot is 12.5%');
  });
});
