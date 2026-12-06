import { buildCandidateRecord, buildScoreBreakdown } from '../testing/candidate-records';
import { buildAnnotatedName } from './annotated-name-view';

function sliceCodePoints(text: string, start: number, end: number): string {
  return Array.from(text).slice(start, end).join('');
}

describe('buildAnnotatedName', () => {
  it('underlines each feature the waterfall shows, on the defanged name, biggest push first', () => {
    const candidate = buildCandidateRecord();
    const annotated = buildAnnotatedName({
      candidate,
      breakdown: buildScoreBreakdown(),
      officialDomainNames: ['polarpay.test'],
    });
    const name = candidate.display_domain_name;
    expect(
      annotated.marks.reasons.map((reason) => [
        reason.key,
        reason.tone,
        reason.spans.map((span) => sliceCodePoints(name, span.start, span.end)),
      ]),
    ).toEqual([
      ['brand_similarity', 'raises', ['polarpay']],
      ['phishing_word_count', 'raises', ['login']],
      ['brand_with_phishing_word', 'raises', ['polarpay', 'login']],
      ['top_level_domain', 'lowers', ['example']],
      ['hyphen_count', 'raises', ['-']],
    ]);
    expect(annotated.hasReasonMarks).toBe(true);
    expect(annotated.hasChanges).toBe(false);
    expect(annotated.comparedDomainName).toBeNull();
  });

  it('marks where a typo leaves letters out, compared with the closest official name', () => {
    const annotated = buildAnnotatedName({
      candidate: buildCandidateRecord({
        display_domain_name: 'polapay[.]test',
        matched_text: 'polapay',
        match_kind: 'typo',
      }),
      breakdown: null,
      officialDomainNames: ['polarpay.test'],
    });
    expect(annotated.marks).toEqual({ reasons: [], changedSpans: [], omissionPositions: [4] });
    expect(annotated.comparedDomainName).toBe('polarpay.test');
    expect(annotated.hasOmissions).toBe(true);
    expect(annotated.hasReasonMarks).toBe(false);
  });

  it('maps tints and spans on an internationalized name with several dots', () => {
    const name = 'polаrpay-login[.]example[.]com';
    const breakdown = buildScoreBreakdown({
      contributions: [
        {
          feature: 'lookalike_letters',
          label: '1 look-alike letter',
          contribution: 1.2,
          spans: [{ start: 3, end: 4 }],
        },
        {
          feature: 'top_level_domain',
          label: 'Ends in .com',
          contribution: -0.4,
          spans: [{ start: 23, end: 26 }],
        },
        {
          feature: 'name_length',
          label: 'Name is 26 characters',
          contribution: 0.1,
          spans: [{ start: 20, end: 40 }],
        },
      ],
    });
    const annotated = buildAnnotatedName({
      candidate: buildCandidateRecord({
        display_domain_name: name,
        is_internationalized: true,
        matched_text: 'polаrpay',
        match_kind: 'homoglyph',
      }),
      breakdown,
      officialDomainNames: ['polarpay.test'],
    });
    expect(
      annotated.marks.reasons.map((reason) => [
        reason.key,
        reason.spans.map((span) => sliceCodePoints(name, span.start, span.end)),
      ]),
    ).toEqual([
      ['lookalike_letters', ['а']],
      ['top_level_domain', ['com']],
    ]);
    expect(
      annotated.marks.changedSpans.map((span) => sliceCodePoints(name, span.start, span.end)),
    ).toEqual(['а']);
    expect(annotated.hasChanges).toBe(false);
    expect(annotated.comparedDomainName).toBeNull();
  });

  it('tints a Latin look-alike and names the official name it differs from', () => {
    const annotated = buildAnnotatedName({
      candidate: buildCandidateRecord({
        display_domain_name: 'p0larpay-verify[.]test',
        matched_text: 'p0larpay',
        match_kind: 'homoglyph',
      }),
      breakdown: null,
      officialDomainNames: ['polarpay.test'],
    });
    expect(annotated.marks.changedSpans).toEqual([{ start: 1, end: 2 }]);
    expect(annotated.hasChanges).toBe(true);
    expect(annotated.comparedDomainName).toBe('polarpay.test');
  });

  it('marks nothing without a breakdown or a close official name', () => {
    const annotated = buildAnnotatedName({
      candidate: buildCandidateRecord(),
      breakdown: null,
      officialDomainNames: [],
    });
    expect(annotated.marks).toEqual({ reasons: [], changedSpans: [], omissionPositions: [] });
    expect(annotated.hasReasonMarks || annotated.hasChanges || annotated.hasOmissions).toBe(false);
  });
});
