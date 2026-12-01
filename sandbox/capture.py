import sys
from pathlib import Path
from typing import Final

from captures.capture_runner import CaptureRunner
from captures.clock import SystemClock
from captures.event_log import EventLog
from captures.request_policy import RequestPolicy
from captures.result_writer import ResultWriter

JOB_FILE: Final = Path("/job/job.json")
OUTPUT_FOLDER: Final = Path("/out")


def main() -> int:
    """Run one capture with the production request policy and return the exit code."""
    clock = SystemClock()
    runner = CaptureRunner(
        job_file=JOB_FILE,
        writer=ResultWriter(OUTPUT_FOLDER),
        policy=RequestPolicy(),
        clock=clock,
        event_log=EventLog(clock=clock),
    )
    return runner.run()


if __name__ == "__main__":
    sys.exit(main())
