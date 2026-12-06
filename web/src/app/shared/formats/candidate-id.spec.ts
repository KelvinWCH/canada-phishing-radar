import { describe, expect, it } from 'vitest';
import { candidateDetailsFileName, isCandidateId } from './candidate-id';

describe('isCandidateId', () => {
  it('accepts twelve lowercase hex characters only', () => {
    expect(isCandidateId('0123456789ab')).toBe(true);
    expect(isCandidateId('0123456789AB')).toBe(false);
    expect(isCandidateId('0123456789a')).toBe(false);
    expect(isCandidateId('0123456789abc')).toBe(false);
    expect(isCandidateId('login.example.test')).toBe(false);
    expect(isCandidateId('brand:polarpay')).toBe(false);
    expect(isCandidateId(null)).toBe(false);
    expect(isCandidateId(undefined)).toBe(false);
  });
});

describe('candidateDetailsFileName', () => {
  it('names one file for each first hex digit, a for 0 up to p for f', () => {
    expect(candidateDetailsFileName('0123456789ab')).toBe('candidate-details-a.json');
    expect(candidateDetailsFileName('9fffffffffff')).toBe('candidate-details-j.json');
    expect(candidateDetailsFileName('a00000000000')).toBe('candidate-details-k.json');
    expect(candidateDetailsFileName('f00000000000')).toBe('candidate-details-p.json');
    const digits = Array.from({ length: 16 }, (_, index) => index.toString(16));
    const fileNames = digits.map((digit) => candidateDetailsFileName(`${digit}00000000000`));
    expect(new Set(fileNames).size).toBe(16);
    expect(fileNames.every((name) => /^[a-z][a-z-]{0,40}\.json$/u.test(name ?? ''))).toBe(true);
  });

  it('names no file for a value that is not a candidate id', () => {
    expect(candidateDetailsFileName('login.example.test')).toBeNull();
    expect(candidateDetailsFileName('F00000000000')).toBeNull();
    expect(candidateDetailsFileName('')).toBeNull();
    expect(candidateDetailsFileName(undefined)).toBeNull();
  });
});
