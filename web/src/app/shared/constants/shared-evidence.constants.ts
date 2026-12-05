import type { SharedFact } from '../models/shared-evidence.models';
export const SHARED_FACTS = ['asn', 'registrar', 'page_title'] as const;
export const SHARED_FACT_LABELS: Readonly<Record<SharedFact, string>> = {
  asn: 'Same network as',
  registrar: 'Same registrar as',
  page_title: 'Same page title as',
};
