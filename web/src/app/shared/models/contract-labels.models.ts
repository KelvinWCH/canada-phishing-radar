export interface StatusPresentation {
  readonly label: string;
  readonly tone: StatusTone;
  readonly icon: string;
}

export type StatusTone = 'good' | 'warning' | 'critical' | 'neutral' | 'active';
