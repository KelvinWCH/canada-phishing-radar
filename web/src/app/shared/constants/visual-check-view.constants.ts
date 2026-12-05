import type { ResemblanceStep } from '../models/resemblance-overlay.models';
export const RESEMBLANCE_STEP_STARTS = [1, 3, 5, 7] as const;
export const RESEMBLANCE_LEGEND: readonly {
  readonly step: ResemblanceStep;
  readonly text: string;
}[] = [
  { step: 1, text: '1–3' },
  { step: 2, text: '3–5' },
  { step: 3, text: '5–7' },
  { step: 4, text: '7+' },
];
export const VISUAL_CHECK_NOTE =
  'CLIP compared the screenshot with each brand’s real pages and with ordinary ones. A match is not proof of phishing.';
