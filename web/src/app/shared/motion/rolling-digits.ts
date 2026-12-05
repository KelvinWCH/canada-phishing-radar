import type { RollingCharacter, TextAroundNumber } from '../models/rolling-digits.models';

const DIGIT = /^\d$/;
const FIRST_NUMBER = /\d(?:[\d,.]*\d)?/;
const GRAPHEMES = new Intl.Segmenter('en-CA', { granularity: 'grapheme' });

/** Each character of the text with its place from the right, and its digit when it has one. */
export function splitRollingCharacters(text: string): RollingCharacter[] {
  const characters = Array.from(GRAPHEMES.segment(text), (piece) => piece.segment);
  return characters.map((character, index) => ({
    place: characters.length - 1 - index,
    text: character,
    digit: DIGIT.test(character) ? Number(character) : null,
  }));
}

/** Cuts a text around its first number, or returns null when it has none. */
export function splitAroundNumber(text: string): TextAroundNumber | null {
  const match = FIRST_NUMBER.exec(text);
  if (!match) {
    return null;
  }
  return {
    before: text.slice(0, match.index),
    number: match[0],
    after: text.slice(match.index + match[0].length),
  };
}
