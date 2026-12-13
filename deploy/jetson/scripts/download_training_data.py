import hashlib
import os
import sys
import urllib.request
from pathlib import Path
from typing import Final

USER_AGENT: Final = "phishing-radar-training-download/1.0"
TIMEOUT_SECONDS: Final = 120
CHUNK_BYTES: Final = 1024 * 1024
FILES: Final = (
    (
        "phiusiil.zip",
        "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
        200 * 1024 * 1024,
    ),
    ("tranco-top-1m.csv.zip", "https://tranco-list.eu/top-1m.csv.zip", 100 * 1024 * 1024),
    ("tranco-list-id.txt", "https://tranco-list.eu/top-1m-id", 1024),
)


def download(url: str, path: Path, max_bytes: int) -> None:
    """Stream ``url`` to ``path`` through a temporary file, refusing anything over ``max_bytes``."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    partial_path = path.with_name(path.name + ".part")
    digest = hashlib.sha256()
    size = 0
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response, partial_path.open("wb") as output:
        while chunk := response.read(CHUNK_BYTES):
            size += len(chunk)
            if size > max_bytes:
                partial_path.unlink()
                raise SystemExit(f"{path.name}: larger than {max_bytes} bytes, stopped")
            digest.update(chunk)
            output.write(chunk)
    os.replace(partial_path, path)
    print(f"{path.name}\t{size}\t{digest.hexdigest()}")


def main() -> None:
    """Download every file into the folder named on the command line."""
    folder = Path(sys.argv[1])
    for name, url, max_bytes in FILES:
        download(url, folder / name, max_bytes)


if __name__ == "__main__":
    main()
