import { defang, splitByScript, splitForWrapping } from './defang';

describe('defang', () => {
  it('brackets every dot and breaks the scheme', () => {
    expect(defang('https://login.polarpay.example/reset')).toBe(
      'hxxps://login[.]polarpay[.]example/reset',
    );
  });

  it('leaves an already defanged value unchanged', () => {
    const once = defang('http://polarpay.test');
    expect(defang(once)).toBe(once);
    expect(defang('lumenbank[.]invalid')).toBe('lumenbank[.]invalid');
  });

  it('defangs a mix of bracketed and plain dots', () => {
    expect(defang('a[.]b.c')).toBe('a[.]b[.]c');
  });

  it('brackets every character a browser reads as a dot', () => {
    expect(defang('login\u3002polarpay\uff0eexample\uff61test')).toBe(
      'login[.]polarpay[.]example[.]test',
    );
    expect(defang('login\u2024polarpay\ufe52test')).toBe('login[.]polarpay[.]test');
    expect(defang('login%2epolarpay%2Etest')).toBe('login[.]polarpay[.]test');
  });

  it('breaks every scheme, not just a leading one', () => {
    expect(defang('hxxps://a[.]test/go?next=https://b.test/x HTTP://c.test')).toBe(
      'hxxps://a[.]test/go?next=hxxps://b[.]test/x hxxp://c[.]test',
    );
  });

  it('is idempotent for every dot form and scheme', () => {
    const value = 'https://login\u3002polarpay%2etest/next?u=http://b\uff0etest';
    expect(defang(defang(value))).toBe(defang(value));
  });
});

describe('splitByScript', () => {
  it('marks look-alike letters from other alphabets', () => {
    expect(splitByScript('pаypal[.]test')).toEqual([
      { text: 'p', isNonAscii: false },
      { text: 'а', isNonAscii: true },
      { text: 'ypal[.]test', isNonAscii: false },
    ]);
  });

  it('keeps plain ASCII in one segment', () => {
    expect(splitByScript('polarpay[.]test')).toEqual([
      { text: 'polarpay[.]test', isNonAscii: false },
    ]);
  });
});

describe('splitForWrapping', () => {
  it('allows line breaks after dots, hyphens and URL separators only', () => {
    const pieces = splitForWrapping(splitByScript('hxxps://secure-polarpay[.]example/reset'));
    expect(pieces.map((piece) => piece.text)).toEqual([
      'hxxps:/',
      '/',
      'secure-',
      'polarpay[.]',
      'example/',
      'reset',
    ]);
    expect(pieces.map((piece) => piece.hasBreakAfter)).toEqual([
      true,
      true,
      true,
      true,
      true,
      false,
    ]);
  });

  it('keeps look-alike letters marked and never breaks after the last piece', () => {
    expect(splitForWrapping(splitByScript('pаy[.]test-'))).toEqual([
      { text: 'p', isNonAscii: false, hasBreakAfter: false },
      { text: 'а', isNonAscii: true, hasBreakAfter: false },
      { text: 'y[.]', isNonAscii: false, hasBreakAfter: true },
      { text: 'test-', isNonAscii: false, hasBreakAfter: false },
    ]);
  });
});
