/**
 * What a risk badge says: its label, its tooltip, and the words only screen readers hear after the
 * label.
 */
export interface RiskBadgeText {
  readonly label: string;
  readonly title: string;
  readonly hiddenSuffix: string;
}
