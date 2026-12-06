import { describe, expect, it } from 'vitest';
import {
  candidateQuery,
  formatScoreBand,
  isInScoreBand,
  parseDay,
  parseScoreBand,
  parseTld,
  tldOf,
} from './candidate-query';

describe('candidateQuery', () => {
  it('shows every assessment outcome unless the mark names one', () => {
    expect(candidateQuery({ brand: 'polarpay' })).toEqual({ brand: 'polarpay', assessment: 'all' });
    expect(candidateQuery({ level: 'high', assessment: 'unclear' })).toEqual({
      level: 'high',
      assessment: 'unclear',
    });
  });
});

describe('score bands', () => {
  it('round-trips a band through the address', () => {
    expect(formatScoreBand({ start: 0.8, end: 0.85 })).toBe('0.80-0.85');
    expect(parseScoreBand('0.80-0.85')).toEqual({ start: 0.8, end: 0.85 });
    expect(parseScoreBand('0.95-1.00')).toEqual({ start: 0.95, end: 1 });
  });

  it('refuses malformed, reversed and out-of-range bands', () => {
    for (const value of [undefined, '', '0.8-0.85', '0.85-0.80', '0.80-0.80', '1.05-1.10', 'x']) {
      expect(parseScoreBand(value)).toBeNull();
    }
  });

  it('counts the start of a band, and its end only at 1', () => {
    const band = { start: 0.8, end: 0.85 };
    expect(isInScoreBand(0.8, band)).toBe(true);
    expect(isInScoreBand(0.849, band)).toBe(true);
    expect(isInScoreBand(0.85, band)).toBe(false);
    expect(isInScoreBand(1, { start: 0.95, end: 1 })).toBe(true);
  });
});

describe('parseDay', () => {
  it('accepts real days only', () => {
    expect(parseDay('2026-12-03')).toBe('2026-12-03');
    expect(parseDay('2026-02-30')).toBeNull();
    expect(parseDay('2026-12-3')).toBeNull();
    expect(parseDay('polarpay-login.example')).toBeNull();
    expect(parseDay(undefined)).toBeNull();
  });
});

describe('endings', () => {
  it('reads one label in any script, lowercased', () => {
    expect(parseTld('COM')).toBe('com');
    expect(parseTld('xn--p1ai')).toBe('xn--p1ai');
    expect(parseTld('рф')).toBe('рф');
    expect(parseTld('example.com')).toBeNull();
    expect(parseTld('')).toBeNull();
  });

  it('finds the ending of a defanged name', () => {
    expect(tldOf('polarpay-login[.]example[.]com')).toBe('com');
    expect(tldOf('lumenbank[.]TEST')).toBe('test');
  });
});
