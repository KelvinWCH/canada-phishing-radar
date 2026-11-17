"""The ``phishing-radar`` command line."""

import argparse
import logging
import signal
import sys
import threading
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from phishing_radar.app.settings import Settings
from phishing_radar.app.system_clock import SystemClock
from phishing_radar.app.wiring import (
    PipelineJobs,
    build_brand_reference_file,
    build_certificate_backfill,
    build_certificate_watcher,
    build_demo_candidate_assessor,
    build_demo_registrable_name_finder,
    build_demo_score_combiner,
    build_live_training_names,
    build_network_probe,
    build_pipeline_jobs,
    build_public_copy_uploads,
    build_public_site_upload_loop,
    build_r2_public_bucket,
    build_record_stores,
    build_review_report,
    build_risk_model_describer,
    build_risk_model_fine_tuner,
    build_risk_model_trainer,
    build_schedule,
    build_vpn_preflight,
    build_vpn_report_store,
)
from phishing_radar.certificates.jobs.backfill_certificates_job import CertificateBackfillPlan
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.jobs.run_schedule_job import RunScheduleJob, ScheduledJob
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.common.models.job_run import JobRun, JobState
from phishing_radar.public_site.folder_public_bucket import FolderPublicBucket
from phishing_radar.scoring.lightgbm_risk_model import RISK_MODEL_VERSION
from phishing_radar.site.demo_site_data import DemoSiteDataBuilder
from phishing_radar.site.site_file_writer import SiteFileWriter
from phishing_radar.storage.interfaces.record_store import RecordStore
from phishing_radar.storage.visual_brand_check_upgrade import (
    upgrade_visual_brand_checks as upgrade_visual_brand_check_files,
)
from phishing_radar.training.risk_model_fine_tuner import FINE_TUNED_RISK_MODEL_VERSION
from phishing_radar.training.risk_model_insights import INSIGHTS_FILE_NAME
from phishing_radar.training.risk_model_trainer import TRAINED_RISK_MODEL_VERSION, RiskModelTrainingSettings

type Command = Callable[[Settings, argparse.Namespace], int]

EXIT_OK: Final = 0
EXIT_FAILED: Final = 1
EXIT_OUTSIDE_TUNNEL: Final = 2
PREFLIGHT_RETRY_SECONDS: Final = 300.0
LOG_FORMAT: Final = "%(asctime)s %(levelname)s %(name)s: %(message)s"
QUIET_LIBRARY_LOGGER_NAMES: Final = ("httpx", "httpcore", "websockets")

logger = logging.getLogger(__name__)


def run_preflight(settings: Settings, arguments: argparse.Namespace) -> int:
    """Run the VPN preflight in this namespace, save its report, and exit 1 unless every check passed."""
    report = build_vpn_preflight(settings).run()
    build_vpn_report_store(settings).save(report)
    for check in report.checks:
        print(f"{'PASS' if check.passed else 'FAIL'}  {check.name}  ({check.detail})")
    print("preflight passed" if report.passed else "preflight FAILED")
    return EXIT_OK if report.passed else EXIT_FAILED


def publish_demo(settings: Settings, arguments: argparse.Namespace) -> int:
    """Write the synthetic demo dataset (fictional brands, .test domains) to a folder."""
    output_folder = Path(str(arguments.output))
    demo = DemoSiteDataBuilder(
        build_demo_candidate_assessor(), build_demo_score_combiner(), build_demo_registrable_name_finder()
    ).build()
    written = SiteFileWriter(output_folder).write(demo.model_by_file_name, demo.png_bytes_by_file_name)
    print(f"wrote {len(written)} files to {output_folder}")
    return EXIT_OK


def collect_feeds(settings: Settings, arguments: argparse.Namespace) -> int:
    """Fetch the phishing feeds once, through the tunnel."""
    if not is_inside_tunnel(settings):
        return EXIT_OUTSIDE_TUNNEL
    return run_job_once(settings, lambda jobs: jobs.collect_feeds)


def collect_regulator_warnings(settings: Settings, arguments: argparse.Namespace) -> int:
    """Fetch the regulator warning feeds once, through the tunnel."""
    if not is_inside_tunnel(settings):
        return EXIT_OUTSIDE_TUNNEL
    return run_job_once(settings, lambda jobs: jobs.collect_regulator_warnings)


def find_lookalikes(settings: Settings, arguments: argparse.Namespace) -> int:
    """Check the reported URLs stored since the last run for lookalike names."""
    return run_job_once(settings, lambda jobs: jobs.find_lookalikes)


def compact_storage(settings: Settings, arguments: argparse.Namespace) -> int:
    """Merge each store's files from finished days."""
    return run_job_once(settings, lambda jobs: jobs.compact_storage)


def upgrade_visual_brand_checks(settings: Settings, arguments: argparse.Namespace) -> int:
    """Rewrite the visual brand checks stored in schema version 2 in version 3."""
    upgraded_count = upgrade_visual_brand_check_files(settings.parquet_folder, SystemClock())
    print(f"{upgraded_count} visual brand checks rewritten in schema version 3")
    return 0


def enrich_candidates(settings: Settings, arguments: argparse.Namespace) -> int:
    """Look up candidates on RDAP and the urlscan.io search once, through the tunnel."""
    if not is_inside_tunnel(settings):
        return EXIT_OUTSIDE_TUNNEL
    return run_job_once(settings, lambda jobs: jobs.enrich_candidates)


def match_screenshots(settings: Settings, arguments: argparse.Namespace) -> int:
    """Compare the sandbox's unchecked screenshots with the brand references now."""
    return run_job_once(settings, lambda jobs: jobs.match_screenshots)


def build_brand_references(settings: Settings, arguments: argparse.Namespace) -> int:
    """Build the brand matcher's reference file from the hand-picked list, through the tunnel."""
    if not is_inside_tunnel(settings):
        return EXIT_OUTSIDE_TUNNEL
    report = build_brand_reference_file(settings)
    print(report.describe())
    return EXIT_OK


def score_candidates(settings: Settings, arguments: argparse.Namespace) -> int:
    """Score every candidate with the risk model now."""
    return run_job_once(settings, lambda jobs: jobs.score_candidates)


def train_risk_model(settings: Settings, arguments: argparse.Namespace) -> int:
    """Train the risk model from the downloaded training files."""
    output_folder = (
        Path(arguments.output)
        if arguments.output
        else settings.trained_models_folder / TRAINED_RISK_MODEL_VERSION
    )
    report = build_risk_model_trainer(settings, seed=arguments.seed).train(
        settings.training_folder, output_folder
    )
    print(report.describe())
    return EXIT_OK


def fine_tune_risk_model(settings: Settings, arguments: argparse.Namespace) -> int:
    """Fine-tune the trained model on the review log and sampled certificate names."""
    models_folder = settings.trained_models_folder
    base_folder = Path(arguments.base) if arguments.base else models_folder / TRAINED_RISK_MODEL_VERSION
    output_folder = (
        Path(arguments.output) if arguments.output else models_folder / FINE_TUNED_RISK_MODEL_VERSION
    )
    try:
        report = build_risk_model_fine_tuner(settings).fine_tune(
            base_folder, settings.training_folder, build_live_training_names(settings), output_folder
        )
    except ConfigurationError as error:
        print(f"cannot fine-tune the risk model: {error}", file=sys.stderr)
        return EXIT_FAILED
    print(report.describe())
    return EXIT_OK


def describe_risk_model(settings: Settings, arguments: argparse.Namespace) -> int:
    """Describe a trained model on its own test split, into its folder."""
    model_folder = (
        Path(arguments.model) if arguments.model else settings.trained_models_folder / RISK_MODEL_VERSION
    )
    insights = build_risk_model_describer(settings).describe(settings.training_folder, model_folder)
    insights_path = model_folder / INSIGHTS_FILE_NAME
    insights_path.write_text(insights.model_dump_json(indent=2) + "\n", encoding="utf-8")
    site = insights.site
    print(f"{insights.model_version} described in {insights_path}")
    print(
        f"{site.test_rows:,} test rows, {site.test_phishing_rows:,} phishing; "
        f"{len(site.threshold_sample)} sampled names, {len(site.segments)} segments"
    )
    return EXIT_OK


def publish(settings: Settings, arguments: argparse.Namespace) -> int:
    """Write the site's files from the stores now."""
    return run_job_once(settings, lambda jobs: jobs.publish_site_data)


def summarize_reviews(settings: Settings, arguments: argparse.Namespace) -> int:
    """Print how the published risk levels and assessments did on the reviewed candidates."""
    try:
        report = build_review_report(settings)
    except ConfigurationError as error:
        print(f"cannot summarize the reviews: {error}", file=sys.stderr)
        return EXIT_FAILED
    print(report.describe())
    return EXIT_OK


def run_schedule(settings: Settings, arguments: argparse.Namespace) -> int:
    """Wait for a passing VPN preflight, then run the scheduled jobs until stopped."""
    if not is_inside_tunnel(settings):
        return EXIT_OUTSIDE_TUNNEL
    stop_requested = stop_on_terminate()
    if not wait_for_passing_preflight(settings, stop_requested):
        return EXIT_OK
    schedule = build_schedule(settings, sleep=lambda seconds: _wait(stop_requested, seconds))
    schedule.run_forever(should_stop=stop_requested.is_set)
    logger.info("schedule stopped")
    return EXIT_OK


def watch_certificates(settings: Settings, arguments: argparse.Namespace) -> int:
    """Watch the certificate stream until stopped; the stream server runs in the same namespace."""
    if not is_inside_tunnel(settings):
        return EXIT_OUTSIDE_TUNNEL
    stop_requested = stop_on_terminate()
    build_certificate_watcher(settings).watch(should_stop=stop_requested.is_set)
    logger.info("certificate watcher stopped")
    return EXIT_OK


def backfill_certificates(settings: Settings, arguments: argparse.Namespace) -> int:
    """Read a sample of past tiles from the stream's CT logs and keep the lookalikes (inside the VPN only)."""
    if not is_inside_tunnel(settings):
        return EXIT_OUTSIDE_TUNNEL
    plan = CertificateBackfillPlan(
        started_at=parse_utc_time(str(arguments.start)),
        ended_at=parse_utc_time(str(arguments.end)),
        tile_step=int(arguments.tile_step),
        tile_offset=int(arguments.tile_offset),
    )
    clock = SystemClock()
    job = build_certificate_backfill(settings, plan)
    return run_and_record(job, build_record_stores(settings, clock).job_runs, clock)


def upload_public_site(settings: Settings, arguments: argparse.Namespace) -> int:
    """Keep the public bucket level with the site data (inside the VPN only), or write it to a folder."""
    if arguments.to_folder is not None:
        return write_public_copy(settings, Path(str(arguments.to_folder)))
    if not is_inside_tunnel(settings):
        return EXIT_OUTSIDE_TUNNEL
    stop_requested = stop_on_terminate()
    bucket, credentials = build_r2_public_bucket(settings, SystemClock())
    with bucket:
        loop = build_public_site_upload_loop(
            settings,
            bucket=bucket,
            secret_values=(credentials.access_key_id, credentials.secret_access_key),
            sleep=lambda seconds: _wait(stop_requested, seconds),
        )
        if arguments.once:
            run = loop.run_once()
            if run is None:
                print("upload-public-site: nothing published yet")
                return EXIT_OK
            print(f"{run.job_name}: {run.state.value}. {run.message or ''}".rstrip())
            return EXIT_OK if run.state is JobState.OK else EXIT_FAILED
        loop.run_forever(should_stop=stop_requested.is_set)
    logger.info("public site upload stopped")
    return EXIT_OK


def write_public_copy(settings: Settings, folder: Path) -> int:
    """Write the public copy of the site data into ``folder``, as the upload would leave the bucket."""
    upload_job, live_activity_upload = build_public_copy_uploads(settings, FolderPublicBucket(folder))
    outcome = upload_job.run(last_success_at=None)
    has_live_activity = live_activity_upload.upload_if_changed()
    print(f"public copy in {folder}: {outcome.message}" + ("" if has_live_activity else "; no live.json yet"))
    return EXIT_OK


def parse_utc_time(raw: str) -> datetime:
    """Parse an ISO 8601 time from the command line; one without an offset is taken as UTC."""
    moment = datetime.fromisoformat(raw)
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment.astimezone(UTC)


def stop_on_terminate() -> threading.Event:
    """An event that is set when the container is asked to stop (SIGTERM), so loops can finish cleanly."""
    stop_requested = threading.Event()
    signal.signal(signal.SIGTERM, lambda signal_number, frame: stop_requested.set())
    return stop_requested


def is_inside_tunnel(settings: Settings) -> bool:
    """Whether this process runs in the VPN's network namespace; says why not on standard error."""
    if build_network_probe(settings).is_interface_up(settings.tunnel_interface_name):
        return True
    print(
        f"refusing to run: no {settings.tunnel_interface_name} tunnel in this network namespace. "
        "Network commands run only inside the VPN container (docker compose run --rm pipeline ...).",
        file=sys.stderr,
    )
    return False


def wait_for_passing_preflight(settings: Settings, stop_requested: threading.Event) -> bool:
    """Run the VPN preflight until it passes, every five minutes; ``False`` if asked to stop first."""
    while not stop_requested.is_set():
        report = build_vpn_preflight(settings).run()
        build_vpn_report_store(settings).save(report)
        if report.passed:
            logger.info("VPN preflight passed")
            return True
        failed_names = ", ".join(check.name for check in report.checks if not check.passed)
        logger.error("VPN preflight failed (%s); no job runs until it passes", failed_names)
        _wait(stop_requested, PREFLIGHT_RETRY_SECONDS)
    return False


def run_job_once(settings: Settings, select_job: Callable[[PipelineJobs], Job]) -> int:
    """Run one job now and record its run, as the schedule would; exit 1 if it failed."""
    clock = SystemClock()
    stores = build_record_stores(settings, clock)
    job = select_job(build_pipeline_jobs(settings, clock, stores))
    return run_and_record(job, stores.job_runs, clock)


def run_and_record(job: Job, job_run_store: RecordStore[JobRun], clock: Clock) -> int:
    """Run ``job`` once and save its run for the health page; exit 1 if it failed."""
    schedule = RunScheduleJob(
        scheduled_jobs=[ScheduledJob(job=job, interval_seconds=0.0, retry_seconds=0.0)],
        job_run_store=job_run_store,
        clock=clock,
    )
    for run in schedule.run_due_jobs():
        print(f"{run.job_name}: {run.state.value}, {run.item_count} items. {run.message or ''}".rstrip())
        if run.state is not JobState.OK:
            return EXIT_FAILED
    return EXIT_OK


def _wait(stop_requested: threading.Event, seconds: float) -> None:
    stop_requested.wait(seconds)


COMMAND_BY_NAME: Final[dict[str, Command]] = {
    "preflight": run_preflight,
    "publish-demo": publish_demo,
    "collect-feeds": collect_feeds,
    "collect-regulator-warnings": collect_regulator_warnings,
    "find-lookalikes": find_lookalikes,
    "compact-storage": compact_storage,
    "upgrade-visual-brand-checks": upgrade_visual_brand_checks,
    "enrich-candidates": enrich_candidates,
    "match-screenshots": match_screenshots,
    "build-brand-references": build_brand_references,
    "publish": publish,
    "score-candidates": score_candidates,
    "train-risk-model": train_risk_model,
    "fine-tune-risk-model": fine_tune_risk_model,
    "describe-risk-model": describe_risk_model,
    "summarize-reviews": summarize_reviews,
    "run-schedule": run_schedule,
    "watch-certificates": watch_certificates,
    "backfill-certificates": backfill_certificates,
    "upload-public-site": upload_public_site,
}


def build_parser() -> argparse.ArgumentParser:
    """Describe the subcommands."""
    parser = argparse.ArgumentParser(prog="phishing-radar", description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    subcommands.add_parser("preflight", help="run the VPN safety checks inside the tunnel's namespace")
    demo_parser = subcommands.add_parser("publish-demo", help="write the synthetic demo site data")
    demo_parser.add_argument("--output", default="output/demo-site-data", help="folder to write into")
    subcommands.add_parser("collect-feeds", help="fetch the phishing feeds once (inside the VPN only)")
    subcommands.add_parser(
        "collect-regulator-warnings", help="fetch the regulator feeds once (inside the VPN only)"
    )
    subcommands.add_parser("find-lookalikes", help="find lookalike names among newly reported URLs")
    subcommands.add_parser("compact-storage", help="merge each store's files from finished days")
    subcommands.add_parser(
        "upgrade-visual-brand-checks",
        help="rewrite the stored visual brand checks in schema version 3 (once, with the pipeline stopped)",
    )
    subcommands.add_parser(
        "enrich-candidates", help="look up candidates on RDAP and the urlscan.io search (inside the VPN only)"
    )
    subcommands.add_parser(
        "match-screenshots", help="compare unchecked sandbox screenshots with the brand references"
    )
    subcommands.add_parser(
        "build-brand-references",
        help="build the brand matcher's references from config/brand_references.toml (inside the VPN only)",
    )
    subcommands.add_parser("publish", help="write the site's files from the stores")
    subcommands.add_parser("score-candidates", help="score every candidate with the risk model")
    training_parser = subcommands.add_parser(
        "train-risk-model", help="train the risk model from the files in <data folder>/training"
    )
    training_parser.add_argument(
        "--seed", type=int, default=RiskModelTrainingSettings().seed, help="random seed"
    )
    training_parser.add_argument(
        "--output", default=None, help="model folder (default: the trained models folder)"
    )
    fine_tuning_parser = subcommands.add_parser(
        "fine-tune-risk-model",
        help="fine-tune the trained risk model on the candidate review log and sampled certificate names",
    )
    fine_tuning_parser.add_argument(
        "--base", default=None, help="model folder to start from (default: the trained models folder's v1)"
    )
    fine_tuning_parser.add_argument(
        "--output", default=None, help="model folder to write (default: the trained models folder's v2)"
    )
    describe_parser = subcommands.add_parser(
        "describe-risk-model", help="measure a trained model on its own test split, for the model page"
    )
    describe_parser.add_argument(
        "--model", default=None, help="model folder (default: the trained models folder's current model)"
    )
    subcommands.add_parser(
        "summarize-reviews", help="compare the candidate review log with the published candidates"
    )
    subcommands.add_parser("run-schedule", help="run every job on its schedule (inside the VPN only)")
    subcommands.add_parser("watch-certificates", help="watch the certificate stream (inside the VPN only)")
    backfill_parser = subcommands.add_parser(
        "backfill-certificates",
        help="check a sample of past certificates from the stream's CT logs (inside the VPN only)",
    )
    backfill_parser.add_argument("--start", required=True, help="first log time to read, ISO 8601 (UTC)")
    backfill_parser.add_argument("--end", required=True, help="log time to stop before, ISO 8601 (UTC)")
    backfill_parser.add_argument(
        "--tile-step", type=int, default=40, help="read one tile in this many (a tile is 256 certificates)"
    )
    backfill_parser.add_argument(
        "--tile-offset",
        type=int,
        default=0,
        help="start each step this many tiles in, to read tiles a run with the same window and step skipped",
    )
    upload_parser = subcommands.add_parser(
        "upload-public-site",
        help="keep the public bucket level with the site data (inside the VPN only)",
    )
    upload_parser.add_argument("--once", action="store_true", help="upload once and exit")
    upload_parser.add_argument(
        "--to-folder", default=None, help="write the public copy into this folder instead (no network)"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse the command line and run one subcommand."""
    arguments = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format=LOG_FORMAT)
    for library_logger_name in QUIET_LIBRARY_LOGGER_NAMES:
        logging.getLogger(library_logger_name).setLevel(logging.WARNING)
    command_name = str(arguments.command)
    return COMMAND_BY_NAME[command_name](Settings(), arguments)


if __name__ == "__main__":
    sys.exit(main())
