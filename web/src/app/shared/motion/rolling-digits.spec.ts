import { describe, expect, it } from 'vitest';
import { splitAroundNumber, splitRollingCharacters } from './rolling-digits';

describe('rolling digits', () => {
  it('keys each character by its place from the right, and reads its digit', () => {
    expect(splitRollingCharacters('12,345')).toEqual([
      { place: 5, text: '1', digit: 1 },
      { place: 4, text: '2', digit: 2 },
      { place: 3, text: ',', digit: null },
      { place: 2, text: '3', digit: 3 },
      { place: 1, text: '4', digit: 4 },
      { place: 0, text: '5', digit: 5 },
    ]);
  });

  it('keeps a digit in its column as the figure grows', () => {
    const before = splitRollingCharacters('999');
    const after = splitRollingCharacters('1,000');
    expect(before.find((character) => character.place === 0)?.digit).toBe(9);
    expect(after.find((character) => character.place === 0)?.digit).toBe(0);
    expect(after.find((character) => character.place === 4)?.digit).toBe(1);
  });

  it('has nothing to draw for an empty text', () => {
    expect(splitRollingCharacters('')).toEqual([]);
  });
});

describe('text around a number', () => {
  it('cuts a phrase around its first number, grouping included', () => {
    expect(splitAroundNumber('about 14,897 certificates a minute')).toEqual({
      before: 'about ',
      number: '14,897',
      after: ' certificates a minute',
    });
    expect(splitAroundNumber('0.93')).toEqual({ before: '', number: '0.93', after: '' });
  });

  it('has nothing to cut in a text without a number', () => {
    expect(splitAroundNumber('Stream paused')).toBeNull();
  });
});
