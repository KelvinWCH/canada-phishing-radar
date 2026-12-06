const CANDIDATE_ID_PATTERN = /^[0-9a-f]{12}$/;

const HEX_DIGITS = '0123456789abcdef';

const DETAILS_FILE_LETTERS = 'abcdefghijklmnop';

/** Whether a value is a well-formed candidate id. */
export function isCandidateId(value: string | null | undefined): value is string {
  return typeof value === 'string' && CANDIDATE_ID_PATTERN.test(value);
}

/**
 * The one of the 16 candidate details files that holds a candidate's detail, by the first hex digit
 * of its id: candidate-details-a.json for 0, up to candidate-details-p.json for f.
 */
export function candidateDetailsFileName(candidateId: string | null | undefined): string | null {
  if (!isCandidateId(candidateId)) {
    return null;
  }
  const letter = DETAILS_FILE_LETTERS.charAt(HEX_DIGITS.indexOf(candidateId.charAt(0)));
  return `candidate-details-${letter}.json`;
}
