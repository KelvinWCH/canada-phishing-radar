import datetime
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from typing import Final

import numpy as np
import onnxruntime
import open_clip
import torch

MODEL_NAME: Final = "ViT-B-32"
MODEL_REPOSITORY: Final = "laion/CLIP-ViT-B-32-laion2B-s34B-b79K"
MODEL_REVISION: Final = "1a25a446712ba5ee05982a381eed697ef9b435cf"
WEIGHTS_FILE_NAME: Final = "open_clip_model.safetensors"
WEIGHTS_SHA256: Final = "ac4f8c4b88af6d963118cbf40ad93176d092abbedfcb752601ae1866352656e6"
ENCODER_FILE_NAME: Final = "image-encoder.onnx"
METADATA_FILE_NAME: Final = "image-encoder.json"
IMAGE_SIZE: Final = 224
OPSET_VERSION: Final = 18
CHECK_IMAGE_COUNT: Final = 8
MIN_AGREEMENT: Final = 0.999


class _NormalizedImageEncoder(torch.nn.Module):
    """CLIP's image tower, with its output scaled to length 1 so a dot product is the cosine similarity."""

    def __init__(self, model: torch.nn.Module) -> None:
        super().__init__()
        self._model = model

    def forward(self, pixels: torch.Tensor) -> torch.Tensor:
        embeddings = self._model.encode_image(pixels)
        return torch.nn.functional.normalize(embeddings, dim=-1)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _load_encoder(weights_path: Path) -> tuple[_NormalizedImageEncoder, list[float], list[float]]:
    model, _, preprocess = open_clip.create_model_and_transforms(MODEL_NAME, pretrained=str(weights_path))
    model.eval()
    normalize = preprocess.transforms[-1]
    return (
        _NormalizedImageEncoder(model).eval(),
        [float(value) for value in normalize.mean],
        [float(value) for value in normalize.std],
    )


def _export(encoder: _NormalizedImageEncoder, onnx_path: Path) -> None:
    example = torch.zeros(1, 3, IMAGE_SIZE, IMAGE_SIZE)
    with torch.no_grad():
        torch.onnx.export(
            encoder,
            (example,),
            str(onnx_path),
            input_names=["pixels"],
            output_names=["embeddings"],
            dynamic_axes={"pixels": {0: "batch"}, "embeddings": {0: "batch"}},
            opset_version=OPSET_VERSION,
            dynamo=False,
        )


def _test_pixels() -> np.ndarray:
    generator = np.random.default_rng(7)
    coarse = generator.normal(size=(CHECK_IMAGE_COUNT, 3, 14, 14)).astype(np.float32)
    return np.repeat(np.repeat(coarse, 16, axis=2), 16, axis=3)


def _check_agreement(encoder: _NormalizedImageEncoder, onnx_path: Path) -> tuple[float, int]:
    pixels = _test_pixels()
    with torch.no_grad():
        expected = encoder(torch.from_numpy(pixels)).numpy()
    session = onnxruntime.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    (actual,) = session.run(["embeddings"], {"pixels": pixels})
    actual = np.asarray(actual, dtype=np.float32)
    return float(np.min(np.sum(expected * actual, axis=1))), int(actual.shape[1])


def main() -> None:
    """Export and check the encoder, then write it and its metadata to the output folder."""
    weights_path = Path(sys.argv[1]) / WEIGHTS_FILE_NAME
    output_folder = Path(sys.argv[2])
    if _sha256(weights_path) != WEIGHTS_SHA256:
        raise SystemExit(f"{weights_path} isn't the pinned weights file")
    output_folder.mkdir(parents=True, exist_ok=True)
    encoder, mean, std = _load_encoder(weights_path)
    with tempfile.TemporaryDirectory(dir=output_folder) as scratch:
        scratch_path = Path(scratch) / ENCODER_FILE_NAME
        _export(encoder, scratch_path)
        agreement, embedding_size = _check_agreement(encoder, scratch_path)
        if agreement < MIN_AGREEMENT:
            raise SystemExit(f"the ONNX encoder agrees only {agreement:.6f} with PyTorch")
        encoder_path = output_folder / ENCODER_FILE_NAME
        scratch_path.replace(encoder_path)
    metadata = {
        "schema_version": 1,
        "model_name": MODEL_NAME,
        "source": f"https://huggingface.co/{MODEL_REPOSITORY}",
        "source_revision": MODEL_REVISION,
        "source_license": "MIT",
        "weights_sha256": WEIGHTS_SHA256,
        "encoder_sha256": _sha256(encoder_path),
        "exported_at": datetime.datetime.now(datetime.UTC).isoformat(),
        "image_size": IMAGE_SIZE,
        "embedding_size": embedding_size,
        "pixel_mean": mean,
        "pixel_std": std,
        "min_agreement_with_pytorch": round(agreement, 6),
        "versions": {
            "torch": torch.__version__,
            "open_clip": open_clip.__version__,
            "onnxruntime": onnxruntime.__version__,
        },
    }
    (output_folder / METADATA_FILE_NAME).write_text(json.dumps(metadata, indent=2) + "\n")
    print(json.dumps(metadata, indent=2))


if __name__ == "__main__":
    main()
