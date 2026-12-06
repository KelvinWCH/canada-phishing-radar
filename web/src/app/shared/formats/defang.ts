import type { DomainNameSegment, DomainNamePiece } from '../models/defang.models';

const DOT_FORMS = /[.\u2024\u3002\ufe52\uff0e\uff61]|%2e/giu;
const SCHEMES = /http(s?):/giu;

/**
 * Defangs a suspected domain name or URL for display, so it can never be followed by accident:
 * every dot form becomes "[.]" and every scheme "hxxp:" or "hxxps:".
 */
export function defang(value: string): string {
  const dotsDefanged = value
    .split('[.]')
    .map((part) => part.replace(DOT_FORMS, '[.]'))
    .join('[.]');
  return dotsDefanged.replace(SCHEMES, 'hxxp$1:');
}

/**
 * Splits a (defanged) domain name into ASCII and non-ASCII runs, so look-alike letters such as a
 * Cyrillic "а" can be highlighted as text without building any markup from data.
 */
export function splitByScript(value: string): DomainNameSegment[] {
  const segments: DomainNameSegment[] = [];
  for (const character of value) {
    const isNonAscii = (character.codePointAt(0) ?? 0) > 0x7f;
    const previous = segments.at(-1);
    if (previous?.isNonAscii === isNonAscii) {
      segments[segments.length - 1] = { text: previous.text + character, isNonAscii };
    } else {
      segments.push({ text: character, isNonAscii });
    }
  }
  return segments;
}

const WRAP_POINT = /(?:\[\.\]|[-/?&=])$/;

/**
 * Cuts segments after each "[.]", hyphen and URL separator, so a long name wraps between its labels
 * on a phone instead of in the middle of a word.
 */
export function splitForWrapping(segments: readonly DomainNameSegment[]): DomainNamePiece[] {
  const pieces = segments.flatMap((segment) =>
    segment.text
      .split(/(?<=\[\.\]|[-/?&=])/)
      .filter((text) => text !== '')
      .map((text) => ({
        text,
        isNonAscii: segment.isNonAscii,
        hasBreakAfter: WRAP_POINT.test(text),
      })),
  );
  const last = pieces.at(-1);
  if (last) {
    pieces[pieces.length - 1] = { ...last, hasBreakAfter: false };
  }
  return pieces;
}
