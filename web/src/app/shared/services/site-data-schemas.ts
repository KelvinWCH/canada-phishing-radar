import './zod-jitless';
import { z } from 'zod';
import type {
  AssessmentOutcome,
  AssessmentReasonKind,
  AssessmentReasonRecord,
  AssessmentRecord,
  BaselineMetrics,
  BrandCategory,
  BrandClosenessRecord,
  BrandCount,
  BrandMatchFacts,
  BrandRecord,
  BrandsFile,
  CalibrationBandRecord,
  CalibrationPoint,
  CampaignRecord,
  CampaignsFile,
  CandidateDetailRecord,
  CandidateDetailsFile,
  CandidateRecord,
  CandidateSummary,
  CandidatesFile,
  CertificateFacts,
  CertificateStreamStatus,
  CombinedScoreFile,
  CombinedScoreRecord,
  ConfusionCounts,
  ContributionScale,
  DailyCount,
  DataSourceRows,
  DatasetKind,
  DayCount,
  DefaultPageClosenessRecord,
  DefaultPageFacts,
  DefaultPageKind,
  DeviceStatus,
  FeatureContributionRecord,
  FeatureImportance,
  GraphEdge,
  GraphFile,
  GraphNode,
  HostingFacts,
  InputFile,
  JobState,
  JobStatus,
  LevelChangeRecord,
  LiveActivityFile,
  LiveComparison,
  LiveModelCheck,
  LiveModelComparison,
  LookalikeSightingRecord,
  MatchKind,
  MatchKindCount,
  MatchThresholdsRecord,
  MinuteCount,
  ModelFile,
  ModelInsightsFile,
  ModelMetrics,
  NameEditKind,
  NameSpanRecord,
  NameVariantRecord,
  OverviewFile,
  OverviewTotals,
  PageCodeFacts,
  PageCodeSign,
  PageDestinationFacts,
  PageDestinationKind,
  PageFacts,
  PageSiteFacts,
  PipelineHealthFile,
  PrPoint,
  PreflightCheck,
  PreflightResult,
  ReferencePageRecord,
  RedirectMethod,
  RedirectStepFacts,
  RegistrableDomainNameCounts,
  RegistrationFacts,
  RegulatorWarningKind,
  RegulatorWarningRecord,
  RegulatorWarningsFile,
  ResemblanceMapRecord,
  ReviewDay,
  ReviewFinding,
  ReviewFindingCount,
  ReviewLevelCount,
  ReviewVerdictCounts,
  ReviewsFile,
  ReviewsFineTuning,
  RiskLevel,
  SampledNameRecord,
  SandboxStatus,
  ScoreBreakdownRecord,
  ScoreBucket,
  ScoreReasonRecord,
  ScoreSignalKind,
  ScoreSignalRecord,
  ScoreSignalSummary,
  SegmentKind,
  SegmentRecord,
  SharedSignal,
  SightingSource,
  SignalKind,
  SiteBuilder,
  SiteBuilderClue,
  SiteBuilderFacts,
  SiteBuilderKind,
  SiteManifest,
  SourceCount,
  SourceRowCounts,
  SourceState,
  SourceStatus,
  SplitRowCounts,
  StorageStatus,
  TestSplitInsights,
  ThresholdCheck,
  ThresholdCountsRecord,
  Thresholds,
  TimelineEventKind,
  TimelineEventRecord,
  TldCount,
  TrainingParameters,
  VisualCheckRecord,
  VpnStatus,
} from '../models/site-data.models';
import type { MutuallyAssignable } from '../models/site-data-schemas.models';

function contractSchema<Contract>() {
  return <Schema extends z.ZodType<Contract>>(
    schema: Schema,
    ..._schemaMatchesContract: MutuallyAssignable<z.output<Schema>, Contract> extends true
      ? []
      : ['the schema output differs from the generated contract type']
  ): z.ZodType<Contract> => schema;
}

const countSchema = z.number().int().min(0);
const scoreSchema = z.number().min(0).max(1);
const timestampSchema = z.iso.datetime();
const dateTextSchema = z.iso.date();
const candidateIdSchema = z.string().regex(/^[0-9a-f]{12}$/);
const sha256Schema = z.string().regex(/^[0-9a-f]{64}$/);

const httpsUrlSchema = z.string().regex(/^https:\/\/[^\s"'<>\\]+$/);
const urlscanResultUrlSchema = z
  .string()
  .regex(
    /^https:\/\/urlscan\.io\/result\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/?$/i,
  );
const screenshotPathSchema = z.string().regex(/^screenshots\/[A-Za-z0-9_-]{1,64}\.(?:png|webp)$/);

export const riskLevelSchema = contractSchema<RiskLevel>()(z.enum(['high', 'medium', 'low']));
const matchKindSchema = contractSchema<MatchKind>()(
  z.enum([
    'typo',
    'homoglyph',
    'combo',
    'brand_in_subdomain',
    'tld_swap',
    'insertion',
    'feed_target',
  ]),
);
const sightingSourceSchema = contractSchema<SightingSource>()(
  z.enum([
    'certificate_stream',
    'phishunt',
    'openphish',
    'phishtank',
    'phishing_database',
    'crt_sh',
    'certificate_backfill',
  ]),
);
const brandCategorySchema = contractSchema<BrandCategory>()(
  z.enum(['bank', 'investing', 'payments', 'fintech', 'credit_union', 'government']),
);
const signalKindSchema = contractSchema<SignalKind>()(
  z.enum(['certificate', 'ip', 'asn_day', 'page_title', 'page_hash', 'registrar_pattern']),
);
const jobStateSchema = contractSchema<JobState>()(z.enum(['ok', 'failed', 'running', 'never']));
const sourceStateSchema = contractSchema<SourceState>()(
  z.enum(['ok', 'failed', 'skipped', 'never']),
);
const datasetKindSchema = contractSchema<DatasetKind>()(z.enum(['live', 'synthetic-demo']));
const regulatorWarningKindSchema = contractSchema<RegulatorWarningKind>()(
  z.enum(['investor_warning', 'investor_alert']),
);
const assessmentOutcomeSchema = contractSchema<AssessmentOutcome>()(
  z.enum(['phishing_signs', 'probably_legitimate', 'unclear']),
);
const assessmentReasonKindSchema = contractSchema<AssessmentReasonKind>()(
  z.enum([
    'reported_by_feed',
    'named_in_regulator_warning',
    'newly_registered',
    'embeds_official_domain_name',
    'brand_named_free_site',
    'brand_sign_in_page',
    'form_posts_elsewhere',
    'phishing_warning_page',
    'brand_only_in_subdomain',
    'host_on_parked_site',
    'not_registered',
    'brand_protection_registrar',
    'long_registered',
    'sends_to_brand_site',
    'page_names_its_site',
    'lure_word_beside_brand',
    'registration_unknown',
    'not_captured',
  ]),
);
const scoreSignalKindSchema = contractSchema<ScoreSignalKind>()(
  z.enum([
    'reported_by_feed',
    'named_in_regulator_warning',
    'phishing_warning_page',
    'registered_within_a_week',
    'registered_within_90_days',
    'shares_with_reported_name',
    'shares_with_new_name',
    'looks_like_the_brand',
    'long_registered',
    'old_swap_or_subdomain',
    'product_word_without_brand',
    'leads_to_brand_site_and_old',
    'host_on_parked_site',
    'not_registered',
    'brand_protection_registrar',
    'shares_certificate_with_brand_held_name',
  ]),
);
const MAX_ASSESSMENT_REASONS = 18;
const SCORE_SIGNAL_KIND_COUNT = 16;
const nameEditKindSchema = contractSchema<NameEditKind>()(
  z.enum([
    'registrable_domain_name',
    'without_phishing_words',
    'without_digits_and_hyphens',
    'dot_com',
    'without_brand_word',
  ]),
);
const MAX_NAME_VARIANTS = 5;
const contributionScaleSchema = contractSchema<ContributionScale>()(
  z.enum(['log_odds', 'score_points']),
);
const timelineEventKindSchema = contractSchema<TimelineEventKind>()(
  z.enum([
    'first_seen',
    'seen_by_another_source',
    'reported_by_feed',
    'registered',
    'certificate_issued',
    'page_scanned',
    'page_captured',
    'scored',
    'risk_level_changed',
    'named_in_regulator_warning',
  ]),
);

const sourceStatusSchema = contractSchema<SourceStatus>()(
  z.strictObject({
    id: z.string(),
    name: z.string(),
    url: httpsUrlSchema,
    license: z.string(),
    last_fetched_at: timestampSchema.nullable(),
    last_status: sourceStateSchema,
    item_count: countSchema,
  }),
);

export const siteManifestSchema = contractSchema<SiteManifest>()(
  z.strictObject({
    schema_version: z.literal(1),
    dataset_kind: datasetKindSchema,
    generated_at: timestampSchema,
    pipeline_version: z.string(),
    model_version: z.string(),
    files: z.array(z.string()),
    sources: z.array(sourceStatusSchema),
  }),
);

const dayCountSchema = contractSchema<DayCount>()(
  z.strictObject({ date: dateTextSchema, count: countSchema }),
);

const registrableDomainNameCountsSchema = contractSchema<RegistrableDomainNameCounts>()(
  z.strictObject({
    registrable_domain_names: countSchema,
    high: countSchema,
    medium: countSchema,
    low: countSchema,
  }),
);

const overviewTotalsSchema = contractSchema<OverviewTotals>()(
  z.strictObject({
    candidates: countSchema,
    high: countSchema,
    medium: countSchema,
    low: countSchema,
    phishing_signs: countSchema,
    probably_legitimate: countSchema,
    unclear: countSchema,
    new_24h: countSchema,
    high_24h: countSchema,
    brands_targeted: countSchema,
    campaigns: countSchema,
    reported_urls_24h: countSchema,
    certificates_24h: countSchema,
    by_registrable_domain_name: registrableDomainNameCountsSchema.nullish(),
  }),
);

const dailyCountSchema = contractSchema<DailyCount>()(
  z.strictObject({
    date: dateTextSchema,
    candidates: countSchema,
    high: countSchema,
    medium: countSchema,
    low: countSchema,
    reported_urls: countSchema,
    certificates: countSchema,
  }),
);

const brandCountSchema = contractSchema<BrandCount>()(
  z.strictObject({
    brand_id: z.string(),
    display_name: z.string(),
    candidates: countSchema,
    high: countSchema,
    new_24h: countSchema,
  }),
);

const matchKindCountSchema = contractSchema<MatchKindCount>()(
  z.strictObject({ match_kind: matchKindSchema, candidates: countSchema }),
);

const sourceCountSchema = contractSchema<SourceCount>()(
  z.strictObject({ source: sightingSourceSchema, candidates: countSchema }),
);

const tldCountSchema = contractSchema<TldCount>()(
  z.strictObject({ tld: z.string(), candidates: countSchema }),
);

const scoreBucketSchema = contractSchema<ScoreBucket>()(
  z.strictObject({ bucket_start: scoreSchema, bucket_end: scoreSchema, candidates: countSchema }),
);

const candidateSummarySchema = contractSchema<CandidateSummary>()(
  z.strictObject({
    candidate_id: candidateIdSchema,
    display_domain_name: z.string(),
    brand_id: z.string(),
    brand_display_name: z.string(),
    match_kind: matchKindSchema,
    risk_score: scoreSchema,
    risk_level: riskLevelSchema,
    assessment_outcome: assessmentOutcomeSchema,
    first_seen_at: timestampSchema,
  }),
);

export const overviewFileSchema = contractSchema<OverviewFile>()(
  z.strictObject({
    generated_at: timestampSchema,
    window_days: z.literal(30),
    totals: overviewTotalsSchema,
    daily: z.array(dailyCountSchema),
    by_brand: z.array(brandCountSchema),
    by_match_kind: z.array(matchKindCountSchema),
    by_source: z.array(sourceCountSchema),
    by_tld: z.array(tldCountSchema),
    score_histogram: z.array(scoreBucketSchema),
    newest_high: z.array(candidateSummarySchema),
  }),
);

const scoreReasonSchema = contractSchema<ScoreReasonRecord>()(
  z.strictObject({ feature: z.string(), label: z.string(), contribution: z.number() }),
);

const assessmentReasonSchema = contractSchema<AssessmentReasonRecord>()(
  z.strictObject({
    kind: assessmentReasonKindSchema,
    points_to: assessmentOutcomeSchema,
    detail: z.string(),
  }),
);

const assessmentSchema = contractSchema<AssessmentRecord>()(
  z.strictObject({
    outcome: assessmentOutcomeSchema,
    reasons: z.array(assessmentReasonSchema).max(MAX_ASSESSMENT_REASONS),
  }),
);

const registrationFactsSchema = contractSchema<RegistrationFacts>()(
  z.strictObject({
    registered_on: dateTextSchema.nullable(),
    registrar: z.string().nullable(),
    age_days: countSchema.nullable(),
  }),
);

const hostingFactsSchema = contractSchema<HostingFacts>()(
  z.strictObject({
    asn: countSchema.nullable(),
    asn_name: z.string().nullable(),
    country: z.string().nullable(),
  }),
);

const certificateFactsSchema = contractSchema<CertificateFacts>()(
  z.strictObject({
    issuer: z.string().nullable(),
    not_before: timestampSchema.nullable(),
    san_count: countSchema.nullable(),
  }),
);

const brandMatchFactsSchema = contractSchema<BrandMatchFacts>()(
  z.strictObject({ brand_id: z.string(), similarity: scoreSchema }),
);

const pageDestinationKindSchema = contractSchema<PageDestinationKind>()(
  z.enum(['own_site', 'brand_site', 'other_site']),
);

const pageDestinationFactsSchema = contractSchema<PageDestinationFacts>()(
  z.strictObject({ kind: pageDestinationKindSchema, display_host: z.string() }),
);

const MAX_FORM_TARGETS = 5;
const MAX_LOADED_FROM_SITES = 8;

const pageSiteFactsSchema = contractSchema<PageSiteFacts>()(
  z.strictObject({ kind: pageDestinationKindSchema, display_host: z.string() }),
);

const pageCodeSignSchema = contractSchema<PageCodeSign>()(
  z.enum([
    'sends_to_chat_app',
    'asks_for_card_number',
    'asks_for_one_time_code',
    'blocks_right_click',
    'hides_its_code',
    'checks_for_automation',
    'hides_from_search_engines',
  ]),
);

const pageCodeFactsSchema = contractSchema<PageCodeFacts>()(
  z.strictObject({
    signs: z.array(pageCodeSignSchema).nullable(),
    loaded_from: z.array(pageSiteFactsSchema).max(MAX_LOADED_FROM_SITES),
    loaded_from_count: countSchema,
  }),
);

const defaultPageKindSchema = contractSchema<DefaultPageKind>()(
  z.enum([
    'server_default',
    'placeholder',
    'parked',
    'suspended',
    'error',
    'browser_check',
    'phishing_warning',
    'shared_sign_in',
  ]),
);

const defaultPageFactsSchema = contractSchema<DefaultPageFacts>()(
  z.strictObject({
    kind: defaultPageKindSchema,
    product_name: z.string().nullable(),
    from_screenshot: z.boolean().optional(),
  }),
);

const siteBuilderSchema = contractSchema<SiteBuilder>()(
  z.enum([
    'lovable',
    'v0',
    'bolt',
    'base44',
    'replit',
    'gumloop',
    'wix',
    'squarespace',
    'wordpress',
    'webflow',
    'framer',
    'shopify',
    'tilda',
    'godaddy',
    'next_starter',
    'vite_starter',
    'react_starter',
  ]),
);

const siteBuilderFactsSchema = contractSchema<SiteBuilderFacts>()(
  z.strictObject({
    builder: siteBuilderSchema,
    kind: contractSchema<SiteBuilderKind>()(
      z.enum(['app_builder', 'site_builder', 'starter_template']),
    ),
    clue: contractSchema<SiteBuilderClue>()(
      z.enum(['page_code', 'loaded_files', 'address', 'title']),
    ),
  }),
);

const MAX_SITE_BUILDERS = 4;
const MAX_REDIRECT_STEPS = 10;

const redirectStepFactsSchema = contractSchema<RedirectStepFacts>()(
  z
    .strictObject({
      kind: pageDestinationKindSchema,
      display_host: z.string(),
      method: contractSchema<RedirectMethod>()(z.enum(['http', 'page'])),
      http_status: z.number().int().min(300).max(399).nullable(),
    })
    .refine((step) => (step.method === 'http') === (step.http_status !== null), {
      message: 'only a server redirect has an HTTP status',
    }),
);

const pageFactsSchema = contractSchema<PageFacts>()(
  z.strictObject({
    title: z.string().nullable(),
    has_login_form: z.boolean().nullable(),
    destination: pageDestinationFactsSchema.nullable(),
    form_targets: z.array(pageSiteFactsSchema).max(MAX_FORM_TARGETS),
    code: pageCodeFactsSchema.nullable(),
    brand_match: brandMatchFactsSchema.nullable(),
    screenshot: screenshotPathSchema.nullable(),
    captured_at: timestampSchema.nullable(),
    urlscan_result_url: urlscanResultUrlSchema.nullable(),
    default_page: defaultPageFactsSchema.nullish(),
    site_builders: z.array(siteBuilderFactsSchema).max(MAX_SITE_BUILDERS).optional(),
    redirects: z.array(redirectStepFactsSchema).max(MAX_REDIRECT_STEPS).nullish(),
  }),
);

const signalPushSchema = z.number().min(-10).max(10);

const scoreSignalRecordSchema = contractSchema<ScoreSignalRecord>()(
  z.strictObject({ kind: scoreSignalKindSchema, push: signalPushSchema, detail: z.string() }),
);

const combinedScoreRecordSchema = contractSchema<CombinedScoreRecord>()(
  z.strictObject({
    name_score: scoreSchema,
    name_level: riskLevelSchema,
    start_log_odds: z.number(),
    signals: z.array(scoreSignalRecordSchema).max(SCORE_SIGNAL_KIND_COUNT),
  }),
);

const candidateRecordSchema = contractSchema<CandidateRecord>()(
  z.strictObject({
    candidate_id: candidateIdSchema,
    display_domain_name: z.string(),
    is_internationalized: z.boolean(),
    brand_id: z.string(),
    brand_display_name: z.string(),
    match_kind: matchKindSchema,
    matched_text: z.string(),
    risk_score: scoreSchema,
    risk_level: riskLevelSchema,
    reasons: z.array(scoreReasonSchema).max(6),
    assessment: assessmentSchema,
    first_seen_at: timestampSchema,
    last_seen_at: timestampSchema,
    sources: z.array(sightingSourceSchema),
    sighting_count: countSchema,
    reported_url_count: countSchema,
    example_urls: z.array(z.string()).max(3),
    sightings_by_day: z.array(dayCountSchema),
    campaign_id: z.string().nullable(),
    registration: registrationFactsSchema.nullable(),
    hosting: hostingFactsSchema.nullable(),
    certificate: certificateFactsSchema.nullable(),
    page: pageFactsSchema.nullable(),
    regulator_warning_ids: z.array(z.string()),
    combined_score: combinedScoreRecordSchema.nullish(),
    registrable_domain_name: z.string().nullish(),
  }),
);

export const candidatesFileSchema = contractSchema<CandidatesFile>()(
  z.strictObject({ generated_at: timestampSchema, candidates: z.array(candidateRecordSchema) }),
);

const nameSpanSchema = contractSchema<NameSpanRecord>()(
  z.strictObject({ start: countSchema, end: countSchema }),
);

const featureContributionSchema = contractSchema<FeatureContributionRecord>()(
  z.strictObject({
    feature: z.string(),
    label: z.string(),
    contribution: z.number(),
    spans: z.array(nameSpanSchema),
  }),
);

const scoreBreakdownSchema = contractSchema<ScoreBreakdownRecord>()(
  z.strictObject({
    model_version: z.string(),
    scale: contributionScaleSchema,
    base_value: z.number(),
    raw_value: z.number(),
    uncalibrated_score: scoreSchema,
    score: scoreSchema,
    contributions: z.array(featureContributionSchema),
  }),
);

const nameVariantSchema = contractSchema<NameVariantRecord>()(
  z.strictObject({
    edit_kind: nameEditKindSchema,
    display_domain_name: z.string(),
    risk_score: scoreSchema,
    risk_level: riskLevelSchema,
  }),
);

const timelineEventSchema = contractSchema<TimelineEventRecord>()(
  z.strictObject({
    kind: timelineEventKindSchema,
    occurred_on: dateTextSchema,
    occurred_at: timestampSchema.nullable(),
    source: sightingSourceSchema.nullable(),
    risk_level: riskLevelSchema.nullable(),
    model_version: z.string().nullable(),
    regulator_warning_id: z.string().nullable(),
  }),
);

const similaritySchema = z.number().min(-1).max(1);
const similarityMarginSchema = z.number().min(0).max(2);
const similarityDropSchema = z.number().min(-2).max(2);
const MAX_VISUAL_CHECK_BRANDS = 5;
const MAX_RESEMBLANCE_GRID_SIDE = 32;
const MAX_REQUIRED_SIMILARITY = 3;

const referencePageSchema = contractSchema<ReferencePageRecord>()(
  z.strictObject({ shows: z.string(), urlscan_result_url: urlscanResultUrlSchema }),
);

const brandClosenessSchema = contractSchema<BrandClosenessRecord>()(
  z.strictObject({
    brand_id: z.string(),
    similarity: similaritySchema,
    reference_page: referencePageSchema.nullable(),
  }),
);

const matchThresholdsSchema = contractSchema<MatchThresholdsRecord>()(
  z.strictObject({
    min_similarity: scoreSchema,
    min_margin_over_unbranded: similarityMarginSchema,
    min_margin_over_next_brand: similarityMarginSchema,
    min_default_page_similarity: scoreSchema.nullish(),
  }),
);

const defaultPageClosenessSchema = contractSchema<DefaultPageClosenessRecord>()(
  z.strictObject({
    kind: defaultPageKindSchema,
    product_name: z.string().nullable(),
    similarity: similaritySchema,
    is_match: z.boolean(),
  }),
);

const gridSideSchema = z.number().int().min(1).max(MAX_RESEMBLANCE_GRID_SIDE);

const resemblanceMapSchema = contractSchema<ResemblanceMapRecord>()(
  z
    .strictObject({
      column_count: gridSideSchema,
      row_count: gridSideSchema,
      similarity_drops: z
        .array(similarityDropSchema)
        .max(MAX_RESEMBLANCE_GRID_SIDE * MAX_RESEMBLANCE_GRID_SIDE),
    })
    .refine((map) => map.similarity_drops.length === map.column_count * map.row_count, {
      message: 'one similarity drop per grid cell',
    }),
);

const visualCheckSchema = contractSchema<VisualCheckRecord>()(
  z.strictObject({
    checked_at: timestampSchema,
    matcher_version: z.string(),
    is_match: z.boolean(),
    brands: z.array(brandClosenessSchema).min(1).max(MAX_VISUAL_CHECK_BRANDS),
    other_brand_count: countSchema,
    unbranded_similarity: similaritySchema.nullable(),
    required_similarity: z.number().min(0).max(MAX_REQUIRED_SIMILARITY),
    thresholds: matchThresholdsSchema,
    resemblance_map: resemblanceMapSchema.nullable(),
    default_page: defaultPageClosenessSchema.nullish(),
  }),
);

const candidateDetailSchema = contractSchema<CandidateDetailRecord>()(
  z.strictObject({
    candidate_id: candidateIdSchema,
    score_breakdown: scoreBreakdownSchema.nullable(),
    name_variants: z.array(nameVariantSchema).max(MAX_NAME_VARIANTS).nullable(),
    timeline: z.array(timelineEventSchema),
    visual_check: visualCheckSchema.nullable(),
  }),
);

export const candidateDetailsFileSchema = contractSchema<CandidateDetailsFile>()(
  z.strictObject({ generated_at: timestampSchema, candidates: z.array(candidateDetailSchema) }),
);

const sharedSignalSchema = contractSchema<SharedSignal>()(
  z.strictObject({ kind: signalKindSchema, value: z.string(), candidate_count: countSchema }),
);

const campaignRecordSchema = contractSchema<CampaignRecord>()(
  z.strictObject({
    campaign_id: z.string(),
    label: z.string(),
    candidate_ids: z.array(candidateIdSchema),
    candidate_count: countSchema,
    brand_ids: z.array(z.string()),
    max_risk_score: scoreSchema,
    risk_level: riskLevelSchema,
    first_seen_at: timestampSchema,
    last_seen_at: timestampSchema,
    shared_signals: z.array(sharedSignalSchema),
  }),
);

export const campaignsFileSchema = contractSchema<CampaignsFile>()(
  z.strictObject({ generated_at: timestampSchema, campaigns: z.array(campaignRecordSchema) }),
);

const graphNodeSchema = contractSchema<GraphNode>()(
  z.strictObject({
    id: z.string(),
    kind: z.enum(['candidate', 'signal']),
    label: z.string(),
    campaign_id: z.string().nullable(),
    risk_level: riskLevelSchema.nullable(),
    signal_kind: signalKindSchema.nullable(),
    size: z.number().min(1).max(10),
    x: z.number(),
    y: z.number(),
  }),
);

const graphEdgeSchema = contractSchema<GraphEdge>()(
  z.strictObject({ source: z.string(), target: z.string(), kind: signalKindSchema }),
);

export const graphFileSchema = contractSchema<GraphFile>()(
  z.strictObject({
    generated_at: timestampSchema,
    nodes: z.array(graphNodeSchema),
    edges: z.array(graphEdgeSchema),
  }),
);

const brandRecordSchema = contractSchema<BrandRecord>()(
  z.strictObject({
    brand_id: z.string(),
    display_name: z.string(),
    category: brandCategorySchema,
    official_domain_names: z.array(z.string()),
    candidates: countSchema,
    high: countSchema,
    new_24h: countSchema,
    last_seen_at: timestampSchema.nullable(),
    daily: z.array(dayCountSchema),
  }),
);

export const brandsFileSchema = contractSchema<BrandsFile>()(
  z.strictObject({ generated_at: timestampSchema, brands: z.array(brandRecordSchema) }),
);

const regulatorWarningRecordSchema = contractSchema<RegulatorWarningRecord>()(
  z.strictObject({
    warning_id: z.string(),
    regulator: z.string(),
    kind: regulatorWarningKindSchema,
    title: z.string(),
    published_on: dateTextSchema,
    url: httpsUrlSchema.nullable(),
    named_domain_names: z.array(z.string()),
    candidate_ids: z.array(candidateIdSchema),
  }),
);

export const regulatorWarningsFileSchema = contractSchema<RegulatorWarningsFile>()(
  z.strictObject({
    generated_at: timestampSchema,
    warnings: z.array(regulatorWarningRecordSchema),
  }),
);

const modelMetricsSchema = contractSchema<ModelMetrics>()(
  z.strictObject({
    pr_auc: scoreSchema,
    roc_auc: scoreSchema,
    precision_at_100: scoreSchema,
    recall_at_precision_90: scoreSchema,
    brier: scoreSchema,
  }),
);

const baselineMetricsSchema = contractSchema<BaselineMetrics>()(
  z.strictObject({ name: z.string(), metrics: modelMetricsSchema }),
);

const thresholdsSchema = contractSchema<Thresholds>()(
  z.strictObject({ high: scoreSchema, medium: scoreSchema }),
);

const confusionCountsSchema = contractSchema<ConfusionCounts>()(
  z.strictObject({
    true_positives: countSchema,
    false_positives: countSchema,
    false_negatives: countSchema,
    true_negatives: countSchema,
  }),
);

const thresholdCheckSchema = contractSchema<ThresholdCheck>()(
  z.strictObject({
    level: z.enum(['high', 'medium']),
    threshold: scoreSchema,
    target_precision: scoreSchema,
    validation_precision: scoreSchema,
    validation_recall: scoreSchema,
    test_precision: scoreSchema,
    test_recall: scoreSchema,
    test_confusion_counts: confusionCountsSchema,
  }),
);

const trainingParametersSchema = contractSchema<TrainingParameters>()(
  z.strictObject({
    seed: z.number().int(),
    tranco_row_limit: countSchema,
    num_threads: countSchema,
    boosting_rounds: countSchema,
    num_leaves: countSchema,
    learning_rate: z.number(),
    min_data_in_leaf: countSchema,
    feature_fraction: scoreSchema,
    bagging_fraction: scoreSchema,
    lambda_l2: z.number(),
    top_level_domain_min_count: countSchema,
    max_top_level_domains: countSchema,
    validation_share: scoreSchema,
    test_share: scoreSchema,
  }),
);

const prPointSchema = contractSchema<PrPoint>()(
  z.strictObject({ recall: scoreSchema, precision: scoreSchema }),
);

const calibrationPointSchema = contractSchema<CalibrationPoint>()(
  z.strictObject({ predicted: scoreSchema, observed: scoreSchema, count: countSchema }),
);

const featureImportanceSchema = contractSchema<FeatureImportance>()(
  z.strictObject({
    feature: z.string(),
    label: z.string(),
    mean_abs_contribution: z.number().min(0),
  }),
);

const dataSourceRowsSchema = contractSchema<DataSourceRows>()(
  z.strictObject({ name: z.string(), license: z.string(), rows: countSchema }),
);

const sourceRowCountsSchema = contractSchema<SourceRowCounts>()(
  z.strictObject({
    source: z.string(),
    license: z.string(),
    rows_read: countSchema,
    ip_hosts_skipped: countSchema,
    unparseable_rows_skipped: countSchema,
    public_suffix_names_skipped: countSchema,
    official_domain_names_dropped: countSchema,
    conflicting_rows_dropped: countSchema,
    duplicate_rows_dropped: countSchema,
    phishing_rows_kept: countSchema,
    legitimate_rows_kept: countSchema,
  }),
);

const splitRowCountsSchema = contractSchema<SplitRowCounts>()(
  z.strictObject({
    split: z.enum(['train', 'validation', 'test']),
    rows: countSchema,
    phishing_rows: countSchema,
  }),
);

const inputFileSchema = contractSchema<InputFile>()(
  z.strictObject({ file_name: z.string(), sha256: sha256Schema }),
);

export const modelFileSchema = contractSchema<ModelFile>()(
  z.strictObject({
    model_version: z.string(),
    trained_at: timestampSchema,
    description: z.string(),
    tree_count: countSchema,
    training_rows: countSchema,
    positive_rows: countSchema,
    feature_count: countSchema,
    training_parameters: trainingParametersSchema,
    metrics: modelMetricsSchema,
    validation_metrics: modelMetricsSchema,
    uncalibrated_metrics: modelMetricsSchema,
    baselines: z.array(baselineMetricsSchema),
    thresholds: thresholdsSchema,
    threshold_checks: z.array(thresholdCheckSchema),
    pr_curve: z.array(prPointSchema),
    calibration: z.array(calibrationPointSchema),
    feature_importance: z.array(featureImportanceSchema),
    data_sources: z.array(dataSourceRowsSchema),
    source_row_counts: z.array(sourceRowCountsSchema),
    conflicting_registrable_domain_names: countSchema,
    host_mismatch_count: countSchema,
    split_row_counts: z.array(splitRowCountsSchema),
    input_files: z.array(inputFileSchema),
    tranco_list_id: z.string().nullable(),
  }),
);

const MAX_THRESHOLD_SAMPLE = 400;
const THRESHOLD_STEP_COUNT = 100;
const CALIBRATION_BAND_COUNT = 10;
const HISTOGRAM_BIN_COUNT = 50;
const MAX_BAND_EXAMPLES = 2;
const MAX_SAMPLE_REASONS = 3;
const LEVEL_CHANGE_CELLS = 9;

const segmentKindSchema = contractSchema<SegmentKind>()(
  z.enum(['label_count', 'top_level_domain_group', 'free_hosting', 'punycode', 'source']),
);

const sampledNameSchema = contractSchema<SampledNameRecord>()(
  z.strictObject({
    display_domain_name: z.string(),
    is_phishing: z.boolean(),
    source: z.string(),
    score: scoreSchema,
    reasons: z.array(scoreReasonSchema).max(MAX_SAMPLE_REASONS),
  }),
);

const thresholdCountsSchema = contractSchema<ThresholdCountsRecord>()(
  z.strictObject({
    threshold: scoreSchema,
    true_positives: countSchema,
    false_positives: countSchema,
    false_negatives: countSchema,
    true_negatives: countSchema,
  }),
);

const calibrationBandSchema = contractSchema<CalibrationBandRecord>()(
  z.strictObject({
    score_from: scoreSchema,
    score_to: scoreSchema,
    rows: countSchema,
    phishing_share: scoreSchema.nullable(),
    mean_score: scoreSchema.nullable(),
    example_names: z.array(z.string()).max(MAX_BAND_EXAMPLES),
  }),
);

const segmentSchema = contractSchema<SegmentRecord>()(
  z.strictObject({
    kind: segmentKindSchema,
    segment: z.string(),
    rows: countSchema,
    phishing_rows: countSchema,
    is_measurable: z.boolean(),
    precision_at_high: scoreSchema.nullable(),
    recall_at_high: scoreSchema.nullable(),
    false_positive_rate_at_high: scoreSchema.nullable(),
  }),
);

const scoreHistogramSchema = z.array(countSchema).length(HISTOGRAM_BIN_COUNT);

const testSplitInsightsSchema = contractSchema<TestSplitInsights>()(
  z.strictObject({
    model_version: z.string(),
    test_rows: countSchema,
    test_phishing_rows: countSchema,
    high_threshold: scoreSchema,
    medium_threshold: scoreSchema,
    threshold_sample: z.array(sampledNameSchema).max(MAX_THRESHOLD_SAMPLE),
    counts_by_threshold: z.array(thresholdCountsSchema).length(THRESHOLD_STEP_COUNT + 1),
    calibration_bands: z.array(calibrationBandSchema).length(CALIBRATION_BAND_COUNT),
    segments: z.array(segmentSchema),
    legitimate_label_count_limit: countSchema,
    legitimate_histogram: scoreHistogramSchema,
    phishing_histogram: scoreHistogramSchema,
  }),
);

const levelChangeSchema = contractSchema<LevelChangeRecord>()(
  z.strictObject({
    risk_level: riskLevelSchema,
    level_without_subdomains: riskLevelSchema,
    candidates: countSchema,
  }),
);

const liveComparisonSchema = contractSchema<LiveComparison>()(
  z.strictObject({
    window_days: countSchema,
    candidates: countSchema,
    histogram: scoreHistogramSchema,
    without_subdomains: z.array(levelChangeSchema).length(LEVEL_CHANGE_CELLS),
  }),
);

export const modelInsightsFileSchema = contractSchema<ModelInsightsFile>()(
  z.strictObject({
    generated_at: timestampSchema,
    test_split: testSplitInsightsSchema,
    live: liveComparisonSchema,
  }),
);

const scoreSignalSummarySchema = contractSchema<ScoreSignalSummary>()(
  z.strictObject({ kind: scoreSignalKindSchema, push: signalPushSchema, candidates: countSchema }),
);

export const combinedScoreFileSchema = contractSchema<CombinedScoreFile>()(
  z.strictObject({
    generated_at: timestampSchema,
    thresholds: thresholdsSchema,
    name_log_odds_limit: z.number().positive(),
    signals: z.array(scoreSignalSummarySchema).length(SCORE_SIGNAL_KIND_COUNT),
  }),
);

const reviewFindingSchema = contractSchema<ReviewFinding>()(
  z.enum([
    'impersonation',
    'squat',
    'unrelated_owner',
    'brand_own',
    'catch_all',
    'supplier',
    'other_abuse',
  ]),
);

const reviewVerdictCountsSchema = contractSchema<ReviewVerdictCounts>()(
  z.strictObject({
    real_lookalike: countSchema,
    false_alarm: countSchema,
    undetermined: countSchema,
  }),
);

const reviewFindingCountSchema = contractSchema<ReviewFindingCount>()(
  z.strictObject({
    finding: reviewFindingSchema,
    verdict: z.enum(['real_lookalike', 'false_alarm']),
    names: countSchema,
    registrable_domain_names: countSchema,
  }),
);

const reviewLevelCountSchema = contractSchema<ReviewLevelCount>()(
  z.strictObject({ risk_level: riskLevelSchema, verdicts: reviewVerdictCountsSchema }),
);

const reviewDaySchema = contractSchema<ReviewDay>()(
  z.strictObject({
    date: dateTextSchema,
    candidates: countSchema,
    certificate_backfill_candidates: countSchema,
    verdicts: reviewVerdictCountsSchema,
  }),
);

const liveModelCheckSchema = contractSchema<LiveModelCheck>()(
  z.strictObject({
    model_version: z.string(),
    names: countSchema,
    real_lookalike_names: countSchema,
    pr_auc: scoreSchema,
    roc_auc: scoreSchema,
    high: confusionCountsSchema,
    high_or_medium: confusionCountsSchema,
    registrable_domain_names: countSchema,
    real_lookalike_registrable_domain_names: countSchema,
    high_by_registrable_domain: confusionCountsSchema,
    high_or_medium_by_registrable_domain: confusionCountsSchema,
  }),
);

const liveModelComparisonSchema = contractSchema<LiveModelComparison>()(
  z.strictObject({
    held_out: z.string(),
    base: liveModelCheckSchema,
    fine_tuned: liveModelCheckSchema,
  }),
);

const reviewsFineTuningSchema = contractSchema<ReviewsFineTuning>()(
  z.strictObject({
    base_model_version: z.string(),
    model_version: z.string(),
    reviewed_names: countSchema,
    left_out_names: countSchema,
    left_out_findings: z.array(reviewFindingSchema),
    real_lookalike_names: countSchema,
    ordinary_names: countSchema,
    replay_rows: countSchema,
    boosting_rounds: countSchema,
    fold_count: countSchema,
    out_of_fold: liveModelComparisonSchema,
    holdout: liveModelComparisonSchema.nullable(),
  }),
);

export const reviewsFileSchema = contractSchema<ReviewsFile>()(
  z.strictObject({
    generated_at: timestampSchema,
    model_version: z.string(),
    reviewers: z.array(z.string()),
    first_reviewed_on: dateTextSchema,
    last_reviewed_on: dateTextSchema,
    names: reviewVerdictCountsSchema,
    registrable_domain_names: reviewVerdictCountsSchema,
    published_names: countSchema,
    findings: z.array(reviewFindingCountSchema),
    is_score_combined: z.boolean(),
    published_levels: z.array(reviewLevelCountSchema).max(3),
    name_levels: z.array(reviewLevelCountSchema).max(3),
    days: z.array(reviewDaySchema).length(30),
    fine_tuning: reviewsFineTuningSchema.nullable(),
  }),
);

const preflightCheckSchema = contractSchema<PreflightCheck>()(
  z.strictObject({ name: z.string(), passed: z.boolean(), detail: z.string().nullable() }),
);

const preflightResultSchema = contractSchema<PreflightResult>()(
  z.strictObject({
    passed: z.boolean(),
    checked_at: timestampSchema.nullable(),
    checks: z.array(preflightCheckSchema),
  }),
);

const jobStatusSchema = contractSchema<JobStatus>()(
  z.strictObject({
    name: z.string(),
    state: jobStateSchema,
    last_started_at: timestampSchema.nullable(),
    last_finished_at: timestampSchema.nullable(),
    duration_seconds: z.number().min(0).nullable(),
    items: countSchema.nullable(),
    message: z.string().nullable(),
  }),
);

const vpnStatusSchema = contractSchema<VpnStatus>()(
  z.strictObject({
    status: z.enum(['up', 'down', 'unknown']),
    exit_city: z.string().nullable(),
    exit_country: z.string().nullable(),
    checked_at: timestampSchema.nullable(),
    preflight: preflightResultSchema,
  }),
);

const sandboxStatusSchema = contractSchema<SandboxStatus>()(
  z.strictObject({
    enabled: z.boolean(),
    reason: z.string().nullable(),
    captures_24h: countSchema,
    preflight: preflightResultSchema,
  }),
);

const certificateStreamStatusSchema = contractSchema<CertificateStreamStatus>()(
  z.strictObject({
    connected: z.boolean(),
    certificates_per_minute: z.number().min(0).nullable(),
    bandwidth_mbps: z.number().min(0).nullable(),
    last_certificate_at: timestampSchema.nullable(),
  }),
);

const storageStatusSchema = contractSchema<StorageStatus>()(
  z.strictObject({ data_bytes: countSchema, disk_free_bytes: countSchema }),
);

const deviceStatusSchema = contractSchema<DeviceStatus>()(
  z.strictObject({
    name: z.string().nullable(),
    memory_total_bytes: countSchema,
    memory_used_bytes: countSchema,
  }),
);

export const pipelineHealthFileSchema = contractSchema<PipelineHealthFile>()(
  z.strictObject({
    generated_at: timestampSchema,
    jobs: z.array(jobStatusSchema),
    vpn: vpnStatusSchema,
    sandbox: sandboxStatusSchema,
    certificate_stream: certificateStreamStatusSchema,
    storage: storageStatusSchema.nullable(),
    is_public_copy: z.boolean().optional(),
    device: deviceStatusSchema.nullable().optional(),
  }),
);

const MAX_FINISHED_MINUTES = 59;
const MAX_NEWEST_SIGHTINGS = 20;
const MAX_LIVE_REASONS = 3;

const minuteCountSchema = contractSchema<MinuteCount>()(
  z.strictObject({
    minute_start: timestampSchema,
    certificates: countSchema,
    candidate_certificates: countSchema,
  }),
);

const lookalikeSightingSchema = contractSchema<LookalikeSightingRecord>()(
  z.strictObject({
    candidate_id: candidateIdSchema,
    display_domain_name: z.string(),
    brand_id: z.string(),
    brand_display_name: z.string(),
    match_kind: matchKindSchema,
    seen_at: timestampSchema,
    risk_score: scoreSchema.nullable(),
    risk_level: riskLevelSchema.nullable(),
    reasons: z.array(scoreReasonSchema).max(MAX_LIVE_REASONS),
  }),
);

export const liveActivityFileSchema = contractSchema<LiveActivityFile>()(
  z.strictObject({
    schema_version: z.literal(1),
    generated_at: timestampSchema,
    finished_minutes: z.array(minuteCountSchema).max(MAX_FINISHED_MINUTES),
    current_minute: minuteCountSchema,
    newest_sightings: z.array(lookalikeSightingSchema).max(MAX_NEWEST_SIGHTINGS),
  }),
);
