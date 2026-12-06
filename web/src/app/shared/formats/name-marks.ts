import type {
  NameMarks,
  CharacterMarks,
  MarkedRun,
  ReasonMark,
  MarkedPiece,
} from '../models/name-marks.models';
import type { CodePointSpan } from '../models/name-span.models';
import { NO_NAME_MARKS } from '../constants/name-marks.constants';

const BREAK_AFTER = new Set(['-', '/', '?', '&', '=']);

function covers(spans: readonly CodePointSpan[], index: number): boolean {
  return spans.some((span) => span.start <= index && index < span.end);
}

function canBreakAfter(characters: readonly string[], index: number): boolean {
  if (index >= characters.length - 1) {
    return false;
  }
  const character = characters[index] ?? '';
  const isDefangedDotEnd =
    character === ']' && characters[index - 1] === '.' && characters[index - 2] === '[';
  return isDefangedDotEnd || BREAK_AFTER.has(character);
}

function readCharacterMarks(character: string, index: number, marks: NameMarks): CharacterMarks {
  const readers = marks.reasons.filter((reason) => covers(reason.spans, index));
  return {
    isNonAscii: (character.codePointAt(0) ?? 0) > 0x7f,
    isChanged: covers(marks.changedSpans, index),
    owner: readers[0] ?? null,
    reasonKeys: readers.map((reason) => reason.key),
  };
}

function isSameMarking(first: CharacterMarks, second: CharacterMarks): boolean {
  return (
    first.isNonAscii === second.isNonAscii &&
    first.isChanged === second.isChanged &&
    first.owner === second.owner &&
    first.reasonKeys.join(' ') === second.reasonKeys.join(' ')
  );
}

/** Cuts a (defanged) name into runs of pieces. */
export function buildMarkedRuns(text: string, marks: NameMarks = NO_NAME_MARKS): MarkedRun[] {
  const characters = Array.from(text);
  const omissions = new Set(marks.omissionPositions);
  const runs: { reason: ReasonMark | null; pieces: MarkedPiece[] }[] = [];
  let pieceText = '';
  let pieceStart = 0;
  for (const [index, character] of characters.entries()) {
    const current = readCharacterMarks(character, index, marks);
    pieceText += character;
    const next = characters[index + 1];
    const isPieceEnd =
      next === undefined ||
      canBreakAfter(characters, index) ||
      omissions.has(index + 1) ||
      !isSameMarking(current, readCharacterMarks(next, index + 1, marks));
    if (!isPieceEnd) {
      continue;
    }
    const piece: MarkedPiece = {
      text: pieceText,
      isNonAscii: current.isNonAscii,
      hasBreakAfter: canBreakAfter(characters, index),
      isChanged: current.isChanged,
      hasOmissionBefore: omissions.has(pieceStart),
      hasOmissionAfter: next === undefined && omissions.has(characters.length),
      reasonKeys: current.reasonKeys,
    };
    const lastRun = runs.at(-1);
    if (lastRun?.reason === current.owner) {
      lastRun.pieces.push(piece);
    } else {
      runs.push({ reason: current.owner, pieces: [piece] });
    }
    pieceText = '';
    pieceStart = index + 1;
  }
  return runs.map((run) => ({
    reasonKey: run.reason?.key ?? null,
    tone: run.reason?.tone ?? null,
    pieces: run.pieces,
  }));
}
