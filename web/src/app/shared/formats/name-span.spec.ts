import {
  mapReadablePositions,
  toDefangedPositionAt,
  toDefangedSpan,
  toReadableName,
} from './name-span';

function sliceCodePoints(text: string, start: number, end: number): string {
  return Array.from(text).slice(start, end).join('');
}

describe('toReadableName', () => {
  it('turns every defanged dot back into a dot', () => {
    expect(toReadableName('login[.]polarpay[.]example[.]test')).toBe('login.polarpay.example.test');
  });
});

describe('toDefangedSpan', () => {
  it('moves a span right by two for every dot before it', () => {
    const defanged = 'secure[.]polarpay[.]example[.]test';
    const span = toDefangedSpan(defanged, { start: 16, end: 23 });
    expect(span).toEqual({ start: 20, end: 27 });
    expect(sliceCodePoints(defanged, span?.start ?? 0, span?.end ?? 0)).toBe('example');
  });

  it('keeps a span that ends just after a dot on the whole "[.]"', () => {
    const defanged = 'polarpay[.]test';
    const span = toDefangedSpan(defanged, { start: 0, end: 9 });
    expect(sliceCodePoints(defanged, span?.start ?? 0, span?.end ?? 0)).toBe('polarpay[.]');
  });

  it('counts an accented letter as one code point', () => {
    const defanged = 'pölarpay-login[.]example[.]test';
    const span = toDefangedSpan(defanged, { start: 9, end: 14 });
    expect(sliceCodePoints(defanged, span?.start ?? 0, span?.end ?? 0)).toBe('login');
    const ending = toDefangedSpan(defanged, { start: 23, end: 27 });
    expect(sliceCodePoints(defanged, ending?.start ?? 0, ending?.end ?? 0)).toBe('test');
  });

  it('counts a letter outside the Basic Multilingual Plane as one code point', () => {
    const defanged = '𝔭olarpay-verify[.]example[.]com';
    const brand = toDefangedSpan(defanged, { start: 0, end: 8 });
    expect(sliceCodePoints(defanged, brand?.start ?? 0, brand?.end ?? 0)).toBe('𝔭olarpay');
    const ending = toDefangedSpan(defanged, { start: 24, end: 27 });
    expect(ending).toEqual({ start: 28, end: 31 });
    expect(sliceCodePoints(defanged, ending?.start ?? 0, ending?.end ?? 0)).toBe('com');
  });

  it('ignores a span that runs past the name, is empty or is reversed', () => {
    const defanged = 'polarpay[.]test';
    expect(toDefangedSpan(defanged, { start: 9, end: 14 })).toBeNull();
    expect(toDefangedSpan(defanged, { start: 20, end: 22 })).toBeNull();
    expect(toDefangedSpan(defanged, { start: 3, end: 3 })).toBeNull();
    expect(toDefangedSpan(defanged, { start: 5, end: 2 })).toBeNull();
    expect(toDefangedSpan(defanged, { start: -1, end: 2 })).toBeNull();
  });

  it('accepts a span that ends exactly at the end of the name', () => {
    expect(toDefangedSpan('polarpay[.]test', { start: 9, end: 13 })).toEqual({
      start: 11,
      end: 15,
    });
  });
});

describe('mapReadablePositions', () => {
  it('lists where each readable character starts, then the end', () => {
    expect(mapReadablePositions('a[.]b')).toEqual([0, 1, 4, 5]);
  });

  it('places a gap before a character, or at the end', () => {
    const positions = mapReadablePositions('lumenbak[.]test');
    expect(toDefangedPositionAt(positions, 7)).toBe(7);
    expect(toDefangedPositionAt(positions, 9)).toBe(11);
    expect(toDefangedPositionAt(positions, 13)).toBe(15);
    expect(toDefangedPositionAt(positions, 14)).toBeNull();
    expect(toDefangedPositionAt(positions, -1)).toBeNull();
  });
});
