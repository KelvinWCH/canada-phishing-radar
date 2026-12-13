import hashlib
import os
import sys
import urllib.request
from pathlib import Path
from typing import Final

USER_AGENT: Final = "phishing-radar-model-download/1.0"
TIMEOUT_SECONDS: Final = 120
CHUNK_BYTES: Final = 1024 * 1024
MODEL_REPOSITORY: Final = "laion/CLIP-ViT-B-32-laion2B-s34B-b79K"
MODEL_REVISION: Final = "1a25a446712ba5ee05982a381eed697ef9b435cf"
WEIGHTS_FILE_NAME: Final = "open_clip_model.safetensors"
WEIGHTS_BYTES: Final = 605_143_316
WEIGHTS_SHA256: Final = "ac4f8c4b88af6d963118cbf40ad93176d092abbedfcb752601ae1866352656e6"
WEIGHTS_URL: Final = (
    f"https://huggingface.co/{MODEL_REPOSITORY}/resolve/{MODEL_REVISION}/{WEIGHTS_FILE_NAME}"
)


def download(url: str, path: Path, *, expected_bytes: int, expected_sha256: str) -> None:
    """Stream ``url`` to ``path`` through a temporary file, keeping it only if its size and hash match."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    partial_path = path.with_name(path.name + ".part")
    digest = hashlib.sha256()
    size = 0
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response, partial_path.open("wb") as output:
            while chunk := response.read(CHUNK_BYTES):
                size += len(chunk)
                if size > expected_bytes:
                    raise SystemExit(f"{path.name}: larger than {expected_bytes} bytes, stopped")
                digest.update(chunk)
                output.write(chunk)
        if size != expected_bytes or digest.hexdigest() != expected_sha256:
            raise SystemExit(f"{path.name}: size or SHA-256 doesn't match the pinned file, discarded")
        os.replace(partial_path, path)
    finally:
        partial_path.unlink(missing_ok=True)
    print(f"{path.name}\t{size}\t{digest.hexdigest()}")


def main() -> None:
    """Download the weights into the folder named on the command line."""
    folder = Path(sys.argv[1])
    download(
        WEIGHTS_URL,
        folder / WEIGHTS_FILE_NAME,
        expected_bytes=WEIGHTS_BYTES,
        expected_sha256=WEIGHTS_SHA256,
    )


if __name__ == "__main__":
    main()
