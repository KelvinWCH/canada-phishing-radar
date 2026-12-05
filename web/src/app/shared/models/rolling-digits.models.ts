/** One character of a figure as a rolling number draws it. */
export interface RollingCharacter {
  readonly place: number;
  readonly text: string;
  readonly digit: number | null;
}

/**
 * A text cut around its first number, so only the number rolls: "about " | "9,000" | " a minute".
 */
export interface TextAroundNumber {
  readonly before: string;
  readonly number: string;
  readonly after: string;
}
