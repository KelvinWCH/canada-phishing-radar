/** One run of characters in a domain name, flagged when it is outside plain ASCII. */
export interface DomainNameSegment {
  readonly text: string;
  readonly isNonAscii: boolean;
}

/** A piece of a segment, and whether a line may break after it. */
export interface DomainNamePiece extends DomainNameSegment {
  readonly hasBreakAfter: boolean;
}
