import { splitByScript, splitForWrapping } from './defang';
import { buildMarkedRuns } from './name-marks';
import type { NameMarks } from '../models/name-marks.models';

function texts(marks: NameMarks, name: string): string[][] {
  return buildMarkedRuns(name, marks).map((run) => run.pieces.map((piece) => piece.text));
}

const NO_MARKS: NameMarks = { reasons: [], changedSpans: [], omissionPositions: [] };

describe('buildMarkedRuns', () => {
  it('cuts an unmarked name exactly as splitForWrapping does, in one run', () => {
    for (const name of [
      'hxxps://secure-polarpay[.]example/reset',
      'pаy[.]test-',
      'polarpay[.]test',
      '𝔭olarpay[.]example',
    ]) {
      const runs = buildMarkedRuns(name);
      expect(runs).toHaveLength(1);
      expect(runs[0]?.reasonKey).toBeNull();
      expect(
        runs[0]?.pieces.map(({ text, isNonAscii, hasBreakAfter }) => ({
          text,
          isNonAscii,
          hasBreakAfter,
        })),
      ).toEqual(splitForWrapping(splitByScript(name)));
    }
  });

  it('gives each reason its own underlined run, the first reason owning an overlap', () => {
    const marks: NameMarks = {
      ...NO_MARKS,
      reasons: [
        { key: 'brand_similarity', tone: 'raises', spans: [{ start: 0, end: 8 }] },
        { key: 'phishing_word_count', tone: 'raises', spans: [{ start: 9, end: 14 }] },
        {
          key: 'brand_with_phishing_word',
          tone: 'raises',
          spans: [
            { start: 0, end: 8 },
            { start: 9, end: 14 },
          ],
        },
        { key: 'top_level_domain', tone: 'lowers', spans: [{ start: 14, end: 24 }] },
      ],
    };
    const runs = buildMarkedRuns('polarpay-login[.]example', marks);
    expect(runs.map((run) => [run.reasonKey, run.tone])).toEqual([
      ['brand_similarity', 'raises'],
      [null, null],
      ['phishing_word_count', 'raises'],
      ['top_level_domain', 'lowers'],
    ]);
    expect(texts(marks, 'polarpay-login[.]example')).toEqual([
      ['polarpay'],
      ['-'],
      ['login'],
      ['[.]', 'example'],
    ]);
    expect(runs[0]?.pieces[0]?.reasonKeys).toEqual([
      'brand_similarity',
      'brand_with_phishing_word',
    ]);
    expect(runs[1]?.pieces[0]?.reasonKeys).toEqual([]);
  });

  it('keeps the wrap points inside an underlined run', () => {
    const marks: NameMarks = {
      ...NO_MARKS,
      reasons: [{ key: 'name_length', tone: 'lowers', spans: [{ start: 0, end: 22 }] }],
    };
    const runs = buildMarkedRuns('secure-polarpay[.]test', marks);
    expect(runs.map((run) => run.pieces.map((piece) => [piece.text, piece.hasBreakAfter]))).toEqual(
      [
        [
          ['secure-', true],
          ['polarpay[.]', true],
          ['test', false],
        ],
      ],
    );
  });

  it('tints the characters that differ and marks where letters are left out', () => {
    const marks: NameMarks = {
      reasons: [],
      changedSpans: [{ start: 4, end: 5 }],
      omissionPositions: [8, 16],
    };
    const pieces = buildMarkedRuns('pola-rpay[.]test', marks).flatMap((run) => run.pieces);
    expect(
      pieces.map((piece) => [
        piece.text,
        piece.isChanged,
        piece.hasOmissionBefore,
        piece.hasOmissionAfter,
      ]),
    ).toEqual([
      ['pola', false, false, false],
      ['-', true, false, false],
      ['rpa', false, false, false],
      ['y[.]', false, true, false],
      ['test', false, false, true],
    ]);
  });

  it('marks letters left out at the very end on the last piece', () => {
    const pieces = buildMarkedRuns('harbourline', {
      ...NO_MARKS,
      omissionPositions: [11],
    }).flatMap((run) => run.pieces);
    expect(pieces.map((piece) => [piece.text, piece.hasOmissionAfter])).toEqual([
      ['harbourline', true],
    ]);
  });

  it('keeps look-alike letters highlighted inside a mark', () => {
    const runs = buildMarkedRuns('polаrpay[.]test', {
      ...NO_MARKS,
      reasons: [{ key: 'brand_similarity', tone: 'raises', spans: [{ start: 0, end: 8 }] }],
      changedSpans: [{ start: 3, end: 4 }],
    });
    expect(runs[0]?.pieces.map((piece) => [piece.text, piece.isNonAscii, piece.isChanged])).toEqual(
      [
        ['pol', false, false],
        ['а', true, true],
        ['rpay', false, false],
      ],
    );
  });
});
