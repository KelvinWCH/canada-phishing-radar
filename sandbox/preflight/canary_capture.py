import argparse
import json
import secrets
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from captures.capture_job import JOB_SCHEMA_VERSION
from captures.capture_runner import CaptureRunner
from captures.clock import SystemClock, format_utc_timestamp
from captures.event_log import STDERR_FILE_DESCRIPTOR, EventLog
from captures.request_policy import CANARY_HOST, CanaryOrigin, RequestPolicy
from captures.result_writer import ResultWriter

JOB_FILE_NAME: Final = "job.json"


def main(arguments: Sequence[str]) -> int:
    """Write a job for the canary page, run one capture of it, and return the capture's exit code."""
    parser = argparse.ArgumentParser(prog="python -m preflight.canary_capture")
    parser.add_argument(
        "--page-path", required=True, help="path on the canary server, such as /pages/login.html"
    )
    parser.add_argument("--canary-port", type=int, required=True)
    parser.add_argument("--job-folder", type=Path, required=True)
    parser.add_argument("--output-folder", type=Path, required=True)
    options = parser.parse_args(arguments)
    page_path: str = options.page_path
    canary_port: int = options.canary_port
    job_folder: Path = options.job_folder
    output_folder: Path = options.output_folder
    if not page_path.startswith("/"):
        parser.error("--page-path must start with /")
    clock = SystemClock()
    job_file = job_folder / JOB_FILE_NAME
    job = {
        "schema_version": JOB_SCHEMA_VERSION,
        "capture_id": secrets.token_hex(8),
        "candidate_id": secrets.token_hex(6),
        "url": f"http://{CANARY_HOST}:{canary_port}{page_path}",
        "queued_at": format_utc_timestamp(clock.now()),
    }
    job_file.write_text(json.dumps(job), encoding="ascii")
    runner = CaptureRunner(
        job_file=job_file,
        writer=ResultWriter(output_folder),
        policy=RequestPolicy(canary_origin=CanaryOrigin(canary_port)),
        clock=clock,
        event_log=EventLog(clock=clock, file_descriptor=STDERR_FILE_DESCRIPTOR),
    )
    return runner.run()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
