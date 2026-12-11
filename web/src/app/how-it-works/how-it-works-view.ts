import type {
  AssessmentOutcome,
  BrandsFile,
  CandidateRecord,
  CandidatesFile,
  ModelFile,
  OverviewFile,
  PipelineHealthFile,
  ReviewsFile,
} from '../shared/models/site-data.models';
import { hasCombinedScore, nameLevelOf, nameScoreOf } from '../shared/formats/combined-score';
import { formatCount, formatExactCount, formatScore } from '../shared/formats/number-format';
import { formatDate, formatDateTime } from '../shared/formats/time-format';
import {
  ASSESSMENT_OUTCOMES,
  MATCH_KIND_LABELS,
  SCORE_SIGNAL_KIND_LABELS,
  SIGHTING_SOURCE_LABELS,
} from '../shared/constants/contract-labels.constants';
import type {
  AccuracySummary,
  ExampleFact,
  HowItWorksView,
  StepFigures,
  TourExample,
  TourStep,
  TrainingSummary,
} from './models/how-it-works-view.models';
import type { PipelineNodeId } from './models/pipeline-diagram.models';
import { toStepIndex } from './pipeline-diagram-view';
import { PIPELINE_STEPS } from './constants/pipeline-steps.constants';
import {
  CERTIFICATE_SOURCES,
  DAY_MILLISECONDS,
  MOVING_SIGNAL_COUNT,
  NO_FIGURES,
  RAISING_REASON_COUNT,
  TRAINING_SOURCE_NAMES,
} from './constants/how-it-works-view.constants';

function countOf(count: number, singular: string, plural: string): string {
  return `${formatCount(count)} ${count === 1 ? singular : plural}`;
}

/** "a and b", "a, b and c". */
export function joinWithAnd(parts: readonly string[]): string {
  if (parts.length <= 1) {
    return parts.join('');
  }
  return `${parts.slice(0, -1).join(', ')} and ${parts.at(-1) ?? ''}`;
}

/** Whether a certificate in the public logs brought the candidate in (else only a feed did). */
export function isFromCertificateLogs(candidate: CandidateRecord): boolean {
  return candidate.sources.some((source) => CERTIFICATE_SOURCES.has(source));
}

/** Whether the image model matched the candidate's screenshot to a brand. */
export function hasVisualMatch(candidate: CandidateRecord): boolean {
  return (candidate.page?.brand_match ?? null) !== null;
}

/** Whether the registration lookup found a date or an age. */
export function hasRegistrationFacts(candidate: CandidateRecord): boolean {
  const registration = candidate.registration;
  return (
    registration !== null && (registration.registered_on !== null || registration.age_days !== null)
  );
}

/**
 * The candidates with one assessment outcome, the best examples first: a screenshot the image model
 * matched to a brand, then a certificate in the logs (so the tour starts where the system does),
 * then any captured page, then registration facts, then the newest.
 */
export function rankOutcomeExamples(
  candidates: readonly CandidateRecord[],
  outcome: AssessmentOutcome,
): CandidateRecord[] {
  return candidates
    .filter((candidate) => candidate.assessment.outcome === outcome)
    .sort(
      (first, second) =>
        Number(hasVisualMatch(second)) - Number(hasVisualMatch(first)) ||
        Number(isFromCertificateLogs(second)) - Number(isFromCertificateLogs(first)) ||
        Number(second.page !== null) - Number(first.page !== null) ||
        Number(hasRegistrationFacts(second)) - Number(hasRegistrationFacts(first)) ||
        Date.parse(second.first_seen_at) - Date.parse(first.first_seen_at) ||
        first.candidate_id.localeCompare(second.candidate_id),
    );
}

/** The name the tour follows: the best example with signs of phishing, else of the next outcome. */
export function pickTourExample(candidates: readonly CandidateRecord[]): CandidateRecord | null {
  for (const outcome of ASSESSMENT_OUTCOMES) {
    const best = rankOutcomeExamples(candidates, outcome)[0];
    if (best) {
      return best;
    }
  }
  return null;
}

/** How many names first seen in the 24 hours before the publish are high on the name alone. */
export function countHighByNameIn24h(
  candidates: readonly CandidateRecord[],
  publishedAt: string,
): number {
  const since = Date.parse(publishedAt) - DAY_MILLISECONDS;
  return candidates.filter(
    (candidate) =>
      Date.parse(candidate.first_seen_at) >= since && nameLevelOf(candidate) === 'high',
  ).length;
}

function describeFirstSighting(candidate: CandidateRecord): string {
  const seenAt = formatDateTime(candidate.first_seen_at);
  if (!isFromCertificateLogs(candidate)) {
    const feeds = joinWithAnd(candidate.sources.map((source) => SIGHTING_SOURCE_LABELS[source]));
    return `${seenAt}, reported by ${feeds}`;
  }
  const issuer = candidate.certificate?.issuer ?? null;
  if (issuer === null) {
    return `${seenAt}, in a new certificate`;
  }
  return `${seenAt}, in ${/^[aeiou]/i.test(issuer) ? 'an' : 'a'} ${issuer} certificate`;
}

function describeRegistration(candidate: CandidateRecord): string {
  const registration = candidate.registration;
  if (registration?.registered_on) {
    return formatDate(registration.registered_on);
  }
  if (registration?.age_days !== null && registration?.age_days !== undefined) {
    return `${countOf(registration.age_days, 'day', 'days')} before it was checked`;
  }
  return 'Not found yet';
}

function describePage(
  candidate: CandidateRecord,
  brandNameById: ReadonlyMap<string, string>,
): string {
  const page = candidate.page;
  if (page === null) {
    return 'Not captured yet';
  }
  const match = page.brand_match;
  if (match !== null) {
    const brand =
      match.brand_id === candidate.brand_id
        ? candidate.brand_display_name
        : (brandNameById.get(match.brand_id) ?? match.brand_id);
    return `Looks like ${brand}’s own page`;
  }
  return page.has_login_form === true
    ? 'Has a sign-in form, but looks like no brand'
    : 'Captured, and looks like no brand';
}

/** What happened to the example at each step, in the order of the steps. */
export function buildExampleFacts(
  candidate: CandidateRecord,
  brandNameById: ReadonlyMap<string, string> = new Map(),
): readonly (readonly ExampleFact[])[] {
  const raising = candidate.reasons
    .filter((reason) => reason.contribution > 0)
    .sort((first, second) => second.contribution - first.contribution)
    .slice(0, RAISING_REASON_COUNT)
    .map((reason) => reason.label);
  const signals = [...(candidate.combined_score?.signals ?? [])]
    .sort((first, second) => Math.abs(second.push) - Math.abs(first.push))
    .slice(0, MOVING_SIGNAL_COUNT)
    .map((signal) => SCORE_SIGNAL_KIND_LABELS[signal.kind]);
  const isCombined = hasCombinedScore(candidate);
  const scoreFacts: ExampleFact[] = [
    {
      kind: 'score',
      label: 'Name score',
      scoreText: formatScore(nameScoreOf(candidate)),
      level: nameLevelOf(candidate),
    },
  ];
  if (raising.length > 0) {
    scoreFacts.push({ kind: 'text', label: 'Pushed up by', text: joinWithAnd(raising) });
  }
  const publishFacts: ExampleFact[] = [
    {
      kind: 'score',
      label: isCombined ? 'Final score' : 'Score',
      scoreText: formatScore(candidate.risk_score),
      level: candidate.risk_level,
    },
  ];
  if (isCombined) {
    publishFacts.push({
      kind: 'text',
      label: 'Moved by',
      text: signals.length > 0 ? joinWithAnd(signals) : 'No fact beyond the name moved it',
    });
  }
  return [
    [{ kind: 'text', label: 'First seen', text: describeFirstSighting(candidate) }],
    [
      { kind: 'text', label: 'Looks like', text: candidate.brand_display_name },
      {
        kind: 'match',
        label: 'How',
        matchLabel: MATCH_KIND_LABELS[candidate.match_kind],
        matchedText: candidate.matched_text,
      },
    ],
    scoreFacts,
    [
      { kind: 'text', label: 'Registered', text: describeRegistration(candidate) },
      { kind: 'text', label: 'The page', text: describePage(candidate, brandNameById) },
      { kind: 'outcome', label: 'Second look', outcome: candidate.assessment.outcome },
    ],
    publishFacts,
  ];
}

/** Each step's counts, each with the time it covers. */
export function buildStepFigures(
  totals: OverviewFile['totals'],
  highByNameIn24h: number,
  sandboxCaptures24h: number | null,
): readonly StepFigures[] {
  const lastDay = 'Last 24 hours';
  const onSite = 'On the site now';
  const checkFigures: StepFigures =
    sandboxCaptures24h === null
      ? {
          windowLabel: onSite,
          main: { valueText: formatCount(totals.phishing_signs), label: 'show signs of phishing' },
          extra: null,
        }
      : {
          windowLabel: lastDay,
          main: {
            valueText: formatCount(sandboxCaptures24h),
            label:
              sandboxCaptures24h === 1
                ? 'page opened in the sandbox'
                : 'pages opened in the sandbox',
          },
          extra: null,
        };
  return [
    {
      windowLabel: lastDay,
      main: { valueText: formatCount(totals.certificates_24h), label: 'certificates' },
      extra: { valueText: formatCount(totals.reported_urls_24h), label: 'reported URLs' },
    },
    {
      windowLabel: lastDay,
      main: {
        valueText: formatCount(totals.new_24h),
        label: totals.new_24h === 1 ? 'lookalike' : 'lookalikes',
      },
      extra: null,
    },
    {
      windowLabel: lastDay,
      main: { valueText: formatCount(highByNameIn24h), label: 'scored high risk' },
      extra: null,
    },
    checkFigures,
    {
      windowLabel: onSite,
      main: {
        valueText: formatCount(totals.candidates),
        label: totals.candidates === 1 ? 'suspected lookalike' : 'suspected lookalikes',
      },
      extra: {
        valueText: formatCount(totals.campaigns),
        label: totals.campaigns === 1 ? 'campaign' : 'campaigns',
      },
    },
  ];
}

/** The counts under the diagram's boxes, each naming the time it covers. */
export function buildNodeCaptions(
  totals: OverviewFile['totals'],
  highByNameIn24h: number,
): Readonly<Record<PipelineNodeId, string | null>> {
  return {
    certificates: `${formatCount(totals.certificates_24h)} in 24 h`,
    reported: `${formatCount(totals.reported_urls_24h)} in 24 h`,
    filter: null,
    candidates: `${formatCount(totals.new_24h)} in 24 h`,
    score: `${formatCount(highByNameIn24h)} high in 24 h`,
    queue: null,
    sandbox: null,
    brand_match: null,
    lookups: null,
    details: null,
    second_look: `${formatCount(totals.phishing_signs)} signs of phishing`,
    campaigns: countOf(totals.campaigns, 'campaign', 'campaigns'),
    final_score: null,
    site: `${formatCount(totals.candidates)} suspected`,
  };
}

/** How often the name score is right on its test split, at the high cut-off; null untrained. */
export function buildAccuracySummary(model: ModelFile | null): AccuracySummary | null {
  const check = model?.threshold_checks.find((item) => item.level === 'high') ?? null;
  if (model === null || check === null) {
    return null;
  }
  const counts = check.test_confusion_counts;
  const tested =
    model.split_row_counts.find((split) => split.split === 'test')?.rows ??
    counts.true_positives + counts.false_positives + counts.false_negatives + counts.true_negatives;
  const flaggedRightInTen = Math.round(check.test_precision * 10);
  const caughtInTen = Math.round(check.test_recall * 10);
  const caughtText = caughtInTen === 5 ? 'about half' : `about ${caughtInTen.toString()} in 10`;
  return {
    testedText: formatExactCount(tested),
    flaggedRightInTen,
    caughtInTen,
    caughtText,
    label:
      `On ${formatExactCount(tested)} names held back from its training data, ` +
      `${flaggedRightInTen.toString()} in 10 of the names it scored high were phishing, and it ` +
      `caught ${caughtText} of the phishing names. Those names come from public lists, ` +
      'not from the live stream on this site.',
  };
}

function describeSourceNote(
  source: string,
  license: string,
  note: string | null,
  trancoRowLimit: number,
): string {
  if (source === 'tranco') {
    return `from the top ${formatExactCount(trancoRowLimit)}`;
  }
  if (note === null) {
    return license;
  }
  return source === 'phiusiil' ? `${note}, ${license}` : note;
}

/**
 * What the model learned from: the public sources, the split, and the fine-tuning on live names.
 */
export function buildTrainingSummary(
  model: ModelFile | null,
  reviews: ReviewsFile | null,
): TrainingSummary | null {
  if (model === null || model.source_row_counts.length === 0) {
    return null;
  }
  const sources = model.source_row_counts.map((row) => {
    const known = TRAINING_SOURCE_NAMES[row.source];
    const words = row.source.replaceAll('_', ' ');
    return {
      prose: known?.prose ?? words,
      row: {
        name: known?.name ?? `${words.charAt(0).toUpperCase()}${words.slice(1)}`,
        note: describeSourceNote(
          row.source,
          row.license,
          known?.note ?? null,
          model.training_parameters.tranco_row_limit,
        ),
        phishingText: row.phishing_rows_kept > 0 ? formatExactCount(row.phishing_rows_kept) : '—',
        legitimateText:
          row.legitimate_rows_kept > 0 ? formatExactCount(row.legitimate_rows_kept) : '—',
      },
    };
  });
  const sourcesText = `Learned from ${joinWithAnd(sources.map((source) => source.prose))}, split by domain.`;
  const { validation_share: validationShare, test_share: testShare } = model.training_parameters;
  const percent = (share: number): string => Math.round(share * 100).toString();
  const splitText =
    `Split ${percent(1 - validationShare - testShare)} / ${percent(validationShare)} / ` +
    `${percent(testShare)} by domain into training, validation and test sets.`;

  const fineTuning = reviews?.fine_tuning ?? null;
  const learned = fineTuning === null ? 0 : fineTuning.reviewed_names - fineTuning.left_out_names;
  const real = fineTuning?.real_lookalike_names ?? 0;
  const ordinary = fineTuning?.ordinary_names ?? 0;
  if (learned <= 0) {
    return {
      sourcesText,
      fineTuningText: null,
      sources: sources.map((s) => s.row),
      splitText,
      fineTuning: [],
    };
  }
  const fineTuningRows = [
    {
      name: 'Reviewed live names',
      note: 'labelled from their stored evidence',
      lookalikeText: formatExactCount(real),
      otherText: formatExactCount(learned - real),
    },
  ];
  if (ordinary > 0) {
    fineTuningRows.push({
      name: 'Ordinary certificate names',
      note: 'a sample of names the filter let through',
      lookalikeText: '—',
      otherText: formatExactCount(ordinary),
    });
  }
  return {
    sourcesText,
    fineTuningText:
      `Fine-tuned on ${formatExactCount(learned)} reviewed live names: ` +
      `${countOf(real, 'real lookalike', 'real lookalikes')} and ` +
      `${countOf(learned - real, 'false alarm', 'false alarms')}.`,
    sources: sources.map((source) => source.row),
    splitText,
    fineTuning: fineTuningRows,
  };
}

/**
 * The page's opening lines. The live rate is on the diagram's certificates box, the same figure
 * the map shows, so the intro gives none of its own.
 */
export const HOW_IT_WORKS_INTRO =
  'Reads every new website certificate as it is issued and flags lookalikes of Canadian ' +
  'financial brands. Runs on one NVIDIA Jetson Orin Nano.';

/** The certificates box's count while the stream is live: "13,481 a minute, live". */
export function describeLiveRate(certificatesPerMinute: number | null): string | null {
  if (certificatesPerMinute === null || certificatesPerMinute < 1) {
    return null;
  }
  return `${formatExactCount(Math.round(certificatesPerMinute))} a minute, live`;
}

export function buildHowItWorksView(data: {
  overview: OverviewFile;
  candidates: CandidatesFile;
  brands: BrandsFile | null;
  pipelineHealth: PipelineHealthFile | null;
  model: ModelFile | null;
  reviews: ReviewsFile | null;
}): HowItWorksView {
  const { totals } = data.overview;
  const candidates = data.candidates.candidates;
  const brandNameById = new Map(
    (data.brands?.brands ?? []).map((brand) => [brand.brand_id, brand.display_name]),
  );
  const highByName = countHighByNameIn24h(candidates, data.overview.generated_at);
  const figures = buildStepFigures(
    totals,
    highByName,
    data.pipelineHealth?.sandbox.captures_24h ?? null,
  );
  const exampleCandidate = pickTourExample(candidates);
  const facts = exampleCandidate === null ? [] : buildExampleFacts(exampleCandidate, brandNameById);
  const steps: TourStep[] = PIPELINE_STEPS.map((step, index) => ({
    ...step,
    index: toStepIndex(index),
    figures: figures[index] ?? NO_FIGURES,
    facts: facts[index] ?? [],
  }));
  const example: TourExample | null =
    exampleCandidate === null
      ? null
      : {
          candidateId: exampleCandidate.candidate_id,
          displayDomainName: exampleCandidate.display_domain_name,
          brandName: exampleCandidate.brand_display_name,
        };
  return {
    intro: HOW_IT_WORKS_INTRO,
    steps,
    captions: buildNodeCaptions(totals, highByName),
    example,
    accuracy: buildAccuracySummary(data.model),
    training: buildTrainingSummary(data.model, data.reviews),
  };
}
