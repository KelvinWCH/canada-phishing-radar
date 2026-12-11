import type {
  DiagramLayout,
  PipelineEdgeSpec,
  PipelineNodeSpec,
  StepTrail,
} from '../models/pipeline-diagram.models';

export const PIPELINE_NODES: readonly PipelineNodeSpec[] = [
  {
    id: 'certificates',
    step: 0,
    kind: 'source',
    title: 'Certificates',
    subtitle: null,
    tip: 'A live stream of every new HTTPS certificate from the public logs.',
    tools: ['Certificate Transparency'],
  },
  {
    id: 'reported',
    step: 0,
    kind: 'source',
    title: 'Reported URLs',
    subtitle: null,
    tip: 'Links people reported to four public phishing feeds.',
    tools: ['PhishTank', 'OpenPhish', 'Phishunt', 'Phishing.Database'],
  },
  {
    id: 'filter',
    step: 1,
    kind: 'process',
    title: 'Lookalike filter',
    subtitle: 'text matching',
    tip: 'Plain text-matching rules, no machine learning. Catches typos, the brand plus a word, swapped endings and look-alike letters.',
    tools: [],
  },
  {
    id: 'candidates',
    step: 1,
    kind: 'store',
    title: 'Candidates',
    subtitle: null,
    tip: 'Every name that looked like a brand, kept for the next steps.',
    tools: ['Parquet'],
  },
  {
    id: 'score',
    step: 2,
    kind: 'model',
    title: 'Name score',
    subtitle: 'boosted trees',
    tip: 'Runs only on names the step 2 rules flagged. A LightGBM model (gradient-boosted trees) rates the name alone from 0 to 1, and SHAP shows which parts pushed it up.',
    tools: ['LightGBM', 'SHAP'],
  },
  {
    id: 'queue',
    step: 3,
    kind: 'process',
    title: 'Capture queue',
    subtitle: 'highest scores first',
    tip: 'Decides which pages to open first. The riskiest names go to the front.',
    tools: [],
  },
  {
    id: 'sandbox',
    step: 3,
    kind: 'isolated',
    title: 'Sandbox',
    subtitle: 'opens the page safely',
    tip: 'A locked-down browser behind a VPN opens the page and saves a screenshot, its redirects and its code. Nothing is typed in.',
    tools: ['Chromium', 'Playwright', 'WireGuard VPN'],
  },
  {
    id: 'brand_match',
    step: 3,
    kind: 'model',
    title: 'Brand match',
    subtitle: 'image model',
    tip: 'An image model (CLIP) compares the screenshot with the brands’ real pages.',
    tools: ['CLIP (ViT-B/32)'],
  },
  {
    id: 'lookups',
    step: 3,
    kind: 'process',
    title: 'Lookups',
    subtitle: 'registration, hosting',
    tip: 'Public records (RDAP) and existing urlscan.io scans show when the domain was registered and where it is hosted.',
    tools: ['RDAP', 'urlscan.io'],
  },
  {
    id: 'details',
    step: 3,
    kind: 'store',
    title: 'Details',
    subtitle: null,
    tip: 'Everything found about the site, gathered for the second look.',
    tools: ['Parquet'],
  },
  {
    id: 'second_look',
    step: 3,
    kind: 'process',
    title: 'Second look',
    subtitle: 'fixed rules',
    tip: 'Hand-written rules weigh the facts beyond the name and give a verdict: signs of phishing, unclear, or probably legitimate.',
    tools: [],
  },
  {
    id: 'campaigns',
    step: 3,
    kind: 'process',
    title: 'Campaign links',
    subtitle: 'shared rare details',
    tip: 'Names that share a rare detail, like a hosting address or a certificate, are grouped as one campaign.',
    tools: [],
  },
  {
    id: 'final_score',
    step: 4,
    kind: 'process',
    title: 'Final score',
    subtitle: 'name score + adjustments',
    tip: 'The name score plus a fixed adjustment for each fact found beyond the name.',
    tools: [],
  },
  {
    id: 'site',
    step: 4,
    kind: 'store',
    title: 'This site',
    subtitle: null,
    tip: 'Static files, updated every few minutes. Every name is labelled suspected, never confirmed.',
    tools: ['Angular', 'Cloudflare'],
  },
];

export const PIPELINE_EDGES: Readonly<Record<string, PipelineEdgeSpec>> = {
  e1: { from: 'certificates', to: 'filter' },
  e2: { from: 'reported', to: 'filter' },
  e3: { from: 'filter', to: 'candidates' },
  e4: { from: 'candidates', to: 'score' },
  e5: { from: 'candidates', to: 'lookups' },
  e6: { from: 'score', to: 'queue' },
  e7: { from: 'score', to: 'final_score' },
  e8: { from: 'queue', to: 'sandbox' },
  e9: { from: 'sandbox', to: 'brand_match' },
  e10: { from: 'sandbox', to: 'details' },
  e11: { from: 'brand_match', to: 'details' },
  e12: { from: 'lookups', to: 'details' },
  e13: { from: 'details', to: 'second_look' },
  e14: { from: 'details', to: 'campaigns' },
  e15: { from: 'second_look', to: 'final_score' },
  e16: { from: 'campaigns', to: 'final_score' },
  e17: { from: 'final_score', to: 'site' },
};

export const WIDE_LAYOUT: DiagramLayout = {
  id: 'wide',
  width: 1240,
  height: 360,
  nodes: {
    certificates: { x: 10, y: 140, width: 120, height: 40 },
    reported: { x: 10, y: 220, width: 120, height: 40 },
    filter: { x: 160, y: 170, width: 120, height: 60 },
    candidates: { x: 300, y: 171, width: 84, height: 58 },
    score: { x: 404, y: 70, width: 130, height: 60 },
    queue: { x: 560, y: 70, width: 120, height: 60 },
    sandbox: { x: 706, y: 70, width: 140, height: 60 },
    brand_match: { x: 872, y: 70, width: 130, height: 60 },
    lookups: { x: 560, y: 270, width: 140, height: 60 },
    details: { x: 811, y: 172, width: 96, height: 58 },
    second_look: { x: 930, y: 170, width: 140, height: 60 },
    campaigns: { x: 930, y: 270, width: 140, height: 60 },
    final_score: { x: 1100, y: 170, width: 136, height: 60 },
    site: { x: 1118, y: 272, width: 100, height: 58 },
  },
  edges: {
    e1: [
      [130, 160],
      [145, 160],
      [145, 192],
      [158, 192],
    ],
    e2: [
      [130, 240],
      [145, 240],
      [145, 208],
      [158, 208],
    ],
    e3: [
      [280, 200],
      [298, 200],
    ],
    e4: [
      [384, 192],
      [394, 192],
      [394, 100],
      [402, 100],
    ],
    e5: [
      [384, 208],
      [548, 208],
      [548, 300],
      [558, 300],
    ],
    e6: [
      [534, 100],
      [558, 100],
    ],
    e7: [
      [469, 70],
      [469, 48],
      [1168, 48],
      [1168, 168],
    ],
    e8: [
      [680, 100],
      [704, 100],
    ],
    e9: [
      [846, 100],
      [870, 100],
    ],
    e10: [
      [776, 130],
      [776, 150],
      [847, 150],
      [847, 170],
    ],
    e11: [
      [937, 130],
      [937, 150],
      [871, 150],
      [871, 170],
    ],
    e12: [
      [700, 300],
      [859, 300],
      [859, 232],
    ],
    e13: [
      [907, 192],
      [928, 192],
    ],
    e14: [
      [907, 210],
      [918, 210],
      [918, 300],
      [928, 300],
    ],
    e15: [
      [1070, 192],
      [1098, 192],
    ],
    e16: [
      [1070, 300],
      [1086, 300],
      [1086, 210],
      [1098, 210],
    ],
    e17: [
      [1168, 230],
      [1168, 270],
    ],
  },
  bands: [
    { start: 0, size: 145 },
    { start: 145, size: 245 },
    { start: 390, size: 158 },
    { start: 548, size: 474 },
    { start: 1022, size: 218 },
  ],
};

export const TALL_LAYOUT: DiagramLayout = {
  id: 'tall',
  width: 352,
  height: 960,
  nodes: {
    certificates: { x: 0, y: 22, width: 160, height: 46 },
    reported: { x: 176, y: 22, width: 160, height: 46 },
    filter: { x: 93, y: 104, width: 150, height: 50 },
    candidates: { x: 120, y: 180, width: 96, height: 58 },
    score: { x: 176, y: 276, width: 160, height: 62 },
    queue: { x: 176, y: 370, width: 160, height: 50 },
    sandbox: { x: 176, y: 446, width: 160, height: 54 },
    brand_match: { x: 176, y: 526, width: 160, height: 50 },
    lookups: { x: 0, y: 446, width: 160, height: 54 },
    details: { x: 120, y: 610, width: 96, height: 50 },
    second_look: { x: 0, y: 700, width: 160, height: 62 },
    campaigns: { x: 176, y: 700, width: 160, height: 62 },
    final_score: { x: 88, y: 806, width: 160, height: 50 },
    site: { x: 118, y: 884, width: 100, height: 58 },
  },
  edges: {
    e1: [
      [80, 68],
      [80, 86],
      [152, 86],
      [152, 102],
    ],
    e2: [
      [256, 68],
      [256, 86],
      [184, 86],
      [184, 102],
    ],
    e3: [
      [168, 154],
      [168, 178],
    ],
    e4: [
      [216, 209],
      [256, 209],
      [256, 274],
    ],
    e5: [
      [120, 209],
      [80, 209],
      [80, 444],
    ],
    e6: [
      [256, 338],
      [256, 368],
    ],
    e7: [
      [336, 307],
      [346, 307],
      [346, 831],
      [250, 831],
    ],
    e8: [
      [256, 420],
      [256, 444],
    ],
    e9: [
      [256, 500],
      [256, 524],
    ],
    e10: [
      [176, 473],
      [168, 473],
      [168, 608],
    ],
    e11: [
      [256, 576],
      [256, 592],
      [184, 592],
      [184, 608],
    ],
    e12: [
      [80, 500],
      [80, 635],
      [118, 635],
    ],
    e13: [
      [160, 660],
      [160, 680],
      [80, 680],
      [80, 698],
    ],
    e14: [
      [176, 660],
      [176, 680],
      [256, 680],
      [256, 698],
    ],
    e15: [
      [80, 762],
      [80, 784],
      [152, 784],
      [152, 804],
    ],
    e16: [
      [256, 762],
      [256, 784],
      [184, 784],
      [184, 804],
    ],
    e17: [
      [168, 856],
      [168, 882],
    ],
  },
  bands: [
    { start: 0, size: 88 },
    { start: 88, size: 168 },
    { start: 256, size: 94 },
    { start: 350, size: 440 },
    { start: 790, size: 170 },
  ],
};

export const STEP_TRAILS: readonly (readonly StepTrail[])[] = [
  [],
  [
    { edgeId: 'e1', delaySeconds: 0 },
    { edgeId: 'e2', delaySeconds: 0 },
    { edgeId: 'e3', delaySeconds: 0.3 },
  ],
  [{ edgeId: 'e4', delaySeconds: 0 }],
  [
    { edgeId: 'e5', delaySeconds: 0 },
    { edgeId: 'e6', delaySeconds: 0 },
    { edgeId: 'e8', delaySeconds: 0.3 },
    { edgeId: 'e12', delaySeconds: 0.3 },
    { edgeId: 'e9', delaySeconds: 0.6 },
    { edgeId: 'e10', delaySeconds: 0.6 },
    { edgeId: 'e11', delaySeconds: 0.8 },
    { edgeId: 'e13', delaySeconds: 1 },
    { edgeId: 'e14', delaySeconds: 1 },
  ],
  [
    { edgeId: 'e7', delaySeconds: 0 },
    { edgeId: 'e15', delaySeconds: 0 },
    { edgeId: 'e16', delaySeconds: 0 },
    { edgeId: 'e17', delaySeconds: 0.3 },
  ],
];

export const STEP_COUNT = 5;

export const WIDE_LAYOUT_MIN_WIDTH_PX = 1000;

export const TALL_WINDOW_HEIGHT_PX = 420;

export const ARROW_LENGTH_PX = 10;

export const EDGE_CORNER_RADIUS_PX = 7;

export const TIP_WIDTH_PX = 288;

export const TIP_GAP_PX = 8;
