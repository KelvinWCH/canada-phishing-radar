import type { PipelineStepCopy } from '../models/how-it-works-view.models';

export const PIPELINE_STEPS: readonly PipelineStepCopy[] = [
  {
    verb: 'Watch',
    icon: 'pi pi-eye',
    line: 'Streams every new website certificate from the public logs.',
    inside: [
      { name: 'Certificates', line: 'a live stream from the public logs' },
      { name: 'Reported URLs', line: 'four public phishing feeds' },
    ],
  },
  {
    verb: 'Spot',
    icon: 'pi pi-filter',
    line: 'Text rules keep names that look like a Canadian brand.',
    inside: [
      {
        name: 'Lookalike filter',
        line: 'typos, brand plus a word, swapped endings and look-alike letters',
      },
    ],
  },
  {
    verb: 'Score',
    icon: 'pi pi-gauge',
    line: 'A LightGBM model scores each name, and SHAP explains why.',
    inside: [
      { name: 'Name score', line: 'gradient-boosted trees score the name alone, from 0 to 1' },
    ],
  },
  {
    verb: 'Check',
    icon: 'pi pi-search',
    line: 'A sandbox opens the page, and CLIP compares it with the brand.',
    inside: [
      { name: 'Lookups', line: 'registration date and hosting' },
      { name: 'Sandbox', line: 'a locked-down browser behind a VPN takes a screenshot' },
      { name: 'Brand match', line: 'CLIP compares the screenshot with the real brand' },
      { name: 'Second look', line: 'fixed rules weigh the evidence' },
      { name: 'Campaign links', line: 'groups names that share rare details' },
    ],
  },
  {
    verb: 'Publish',
    icon: 'pi pi-file-export',
    line: 'Each fact found adjusts the score, and the site updates.',
    inside: [
      { name: 'Final score', line: 'the name score plus a fixed adjustment per fact' },
      { name: 'This site', line: 'static files, every name marked suspected' },
    ],
  },
];
