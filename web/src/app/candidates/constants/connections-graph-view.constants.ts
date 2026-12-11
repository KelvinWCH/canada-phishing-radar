import type { SharedFact } from '../../shared/models/shared-evidence.models';
import type { SignalKind } from '../../shared/models/site-data.models';

export const MAX_CONNECTED_NAMES = 400;

export const CONNECTIONS_STAGE_WIDTH = 360;
export const CONNECTIONS_STAGE_MIN_HEIGHT = 120;
export const CONNECTIONS_STAGE_MAX_HEIGHT = 260;

export const CONNECTION_SIGNAL_KIND_ORDER: readonly SignalKind[] = [
  'certificate',
  'page_hash',
  'ip',
  'registrar_pattern',
  'page_title',
  'asn_day',
];
export const CONNECTION_SIGNAL_KIND_NAMES: Readonly<Record<SignalKind, string>> = {
  certificate: 'certificate',
  page_hash: 'page fingerprint',
  ip: 'IP address',
  registrar_pattern: 'registrar pattern',
  page_title: 'page title',
  asn_day: 'network and day',
};

export const CONNECTION_RECORD_FACT_ORDER: readonly SharedFact[] = [
  'page_title',
  'asn',
  'registrar',
];

export const CONNECTION_RECORD_LABELS: Readonly<Record<SharedFact, string>> = {
  registrar: 'Same registrar',
  asn: 'Same network',
  page_title: 'Same page title',
};

export const CONNECTION_RECORD_STAGE_LABELS: Readonly<Record<SharedFact, string>> = {
  registrar: 'Same registrar',
  asn: 'Same network',
  page_title: 'Same page title',
};

export const CONNECTION_RECORD_ICONS: Readonly<Record<SharedFact, string>> = {
  registrar: 'pi pi-id-card',
  asn: 'pi pi-server',
  page_title: 'pi pi-window-maximize',
};

export const CONNECTION_CAMPAIGN_LABEL = 'Same suspected campaign';
export const CONNECTION_CAMPAIGN_STAGE_LABEL = 'Same campaign';
export const CONNECTION_CAMPAIGN_ICON = 'pi pi-share-alt';
