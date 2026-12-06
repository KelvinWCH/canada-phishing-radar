import { buildScoreWaterfall } from '../charts/score-waterfall-view';
import type { CandidateRecord, ScoreBreakdownRecord } from '../models/site-data.models';
import { defang } from '../formats/defang';
import { findNameDifferences } from '../formats/name-differences';
import {
  mapReadablePositions,
  toDefangedPositionAt,
  toDefangedSpanAt,
  toReadableName,
} from '../formats/name-span';
import type { ReasonMark } from '../models/name-marks.models';
import type { CodePointSpan } from '../models/name-span.models';
import type { AnnotatedName } from '../models/annotated-name-view.models';

function isPresent<T>(value: T | null): value is T {
  return value !== null;
}

function coversAsciiCharacter(characters: readonly string[], span: CodePointSpan): boolean {
  return characters
    .slice(span.start, span.end)
    .some((character) => (character.codePointAt(0) ?? 0) <= 0x7f);
}

function buildReasonMarks(
  breakdown: ScoreBreakdownRecord | null,
  positions: readonly number[],
): ReasonMark[] {
  if (breakdown === null) {
    return [];
  }
  return buildScoreWaterfall(breakdown).flatMap((step) => {
    if (step.feature === null || step.direction === 'none') {
      return [];
    }
    const spans = step.spans.map((span) => toDefangedSpanAt(positions, span)).filter(isPresent);
    return spans.length === 0 ? [] : [{ key: step.feature, tone: step.direction, spans }];
  });
}

export function buildAnnotatedName(input: {
  readonly candidate: CandidateRecord;
  readonly breakdown: ScoreBreakdownRecord | null;
  readonly officialDomainNames: readonly string[];
}): AnnotatedName {
  const { candidate } = input;
  const displayName = defang(candidate.display_domain_name);
  const positions = mapReadablePositions(displayName);
  const reasons = buildReasonMarks(input.breakdown, positions);
  const differences = findNameDifferences({
    readableName: toReadableName(displayName),
    matchedText: candidate.matched_text,
    matchKind: candidate.match_kind,
    officialDomainNames: input.officialDomainNames,
  });
  const changedSpans: CodePointSpan[] =
    differences?.changedSpans.map((span) => toDefangedSpanAt(positions, span)).filter(isPresent) ??
    [];
  const omissionPositions: number[] =
    differences?.omissionPositions
      .map((position) => toDefangedPositionAt(positions, position))
      .filter(isPresent) ?? [];
  const characters = Array.from(displayName);
  const hasChanges = changedSpans.some((span) => coversAsciiCharacter(characters, span));
  const hasOmissions = omissionPositions.length > 0;
  return {
    marks: { reasons, changedSpans, omissionPositions },
    comparedDomainName:
      hasChanges || hasOmissions ? (differences?.officialDomainName ?? null) : null,
    hasReasonMarks: reasons.length > 0,
    hasChanges,
    hasOmissions,
  };
}
