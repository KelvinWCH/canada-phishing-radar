import { findNameDifferences } from './name-differences';

describe('findNameDifferences', () => {
  it('marks where a typo leaves a letter out', () => {
    expect(
      findNameDifferences({
        readableName: 'lumenbak.test',
        matchedText: 'lumenbak',
        matchKind: 'typo',
        officialDomainNames: ['lumenbank.test'],
      }),
    ).toEqual({
      officialDomainName: 'lumenbank.test',
      changedSpans: [],
      omissionPositions: [7],
    });
  });

  it('tints a swapped letter in a typo', () => {
    expect(
      findNameDifferences({
        readableName: 'polarpey.test',
        matchedText: 'polarpey',
        matchKind: 'typo',
        officialDomainNames: ['polarpay.test'],
      })?.changedSpans,
    ).toEqual([{ start: 6, end: 7 }]);
  });

  it('tints the hyphens and digits an insertion adds', () => {
    const differences = findNameDifferences({
      readableName: 'pola-rpay8.example.com',
      matchedText: 'polarpay',
      matchKind: 'insertion',
      officialDomainNames: ['polarpay.test'],
    });
    expect(differences?.changedSpans).toEqual([
      { start: 4, end: 5 },
      { start: 9, end: 10 },
    ]);
    expect(differences?.omissionPositions).toEqual([]);
  });

  it('tints only the look-alike letter in a homoglyph, not the words beside the brand', () => {
    expect(
      findNameDifferences({
        readableName: 'polаrpay-login.example.com',
        matchedText: 'polаrpay',
        matchKind: 'homoglyph',
        officialDomainNames: ['polarpay.test'],
      })?.changedSpans,
    ).toEqual([{ start: 3, end: 4 }]);
  });

  it('tints both letters that stand in for one', () => {
    expect(
      findNameDifferences({
        readableName: 'rnapleridgebank-access.test',
        matchedText: 'rnapleridgebank',
        matchKind: 'homoglyph',
        officialDomainNames: ['mapleridgebank.test'],
      })?.changedSpans,
    ).toEqual([{ start: 0, end: 2 }]);
  });

  it('tints the whole ending when only the ending differs', () => {
    expect(
      findNameDifferences({
        readableName: 'polarpay.example.org',
        matchedText: 'polarpay',
        matchKind: 'tld_swap',
        officialDomainNames: ['polarpay.test'],
      }),
    ).toEqual({
      officialDomainName: 'polarpay.test',
      changedSpans: [{ start: 9, end: 20 }],
      omissionPositions: [],
    });
  });

  it('compares with the closest of several official names', () => {
    expect(
      findNameDifferences({
        readableName: 'northwnd.test',
        matchedText: 'northwnd',
        matchKind: 'typo',
        officialDomainNames: ['northwindcu.test', 'northwind.test'],
      })?.officialDomainName,
    ).toBe('northwind.test');
  });

  it('gives up when the name is too far from every official name', () => {
    expect(
      findNameDifferences({
        readableName: 'rbcroyalbnk.test',
        matchedText: 'rbcroyalbnk',
        matchKind: 'typo',
        officialDomainNames: ['rbc.test'],
      }),
    ).toBeNull();
  });

  it('leaves out the match kinds that are not small edits', () => {
    for (const matchKind of ['combo', 'brand_in_subdomain', 'feed_target'] as const) {
      expect(
        findNameDifferences({
          readableName: 'polarpay-login.test',
          matchedText: 'polarpay',
          matchKind,
          officialDomainNames: ['polarpay.test'],
        }),
      ).toBeNull();
    }
  });

  it('returns null without official names or differences', () => {
    expect(
      findNameDifferences({
        readableName: 'polapay.test',
        matchedText: 'polapay',
        matchKind: 'typo',
        officialDomainNames: [],
      }),
    ).toBeNull();
    expect(
      findNameDifferences({
        readableName: 'polarpay.test',
        matchedText: 'polarpay',
        matchKind: 'tld_swap',
        officialDomainNames: ['polarpay.test'],
      }),
    ).toBeNull();
  });
});
