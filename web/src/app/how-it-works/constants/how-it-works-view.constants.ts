import type { SightingSource } from '../../shared/models/site-data.models';
import type { StepFigures, TrainingSourceName } from '../models/how-it-works-view.models';

export const DAY_MILLISECONDS = 86_400_000;

export const RAISING_REASON_COUNT = 3;

export const MOVING_SIGNAL_COUNT = 2;

export const TRAINING_SOURCE_NAMES: Readonly<Partial<Record<string, TrainingSourceName>>> = {
  phiusiil: {
    prose: 'the PhiUSIIL dataset (UCI)',
    name: 'PhiUSIIL Phishing URL dataset',
    note: 'UCI',
  },
  tranco: { prose: 'the Tranco list of top sites', name: 'Tranco top sites', note: null },
  phishing_feeds: {
    prose: 'four phishing feeds',
    name: 'Four phishing feeds',
    note: 'PhishTank, OpenPhish, Phishunt, Phishing.Database',
  },
};

export const CERTIFICATE_SOURCES: ReadonlySet<SightingSource> = new Set<SightingSource>([
  'certificate_stream',
  'crt_sh',
  'certificate_backfill',
]);

export const NO_FIGURES: StepFigures = {
  windowLabel: '',
  main: { valueText: '', label: '' },
  extra: null,
};
