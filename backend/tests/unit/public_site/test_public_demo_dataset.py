import json
from pathlib import Path
from typing import Final

import pytest

from phishing_radar.public_site.public_site_redactor import PublicSiteRedactor
from phishing_radar.site import contract
from tests.examples.demo_dataset import build_demo

CONTRACT_FOLDER: Final = Path(__file__).resolve().parents[4] / "docs" / "contract"
PUBLIC_DEMO_FOLDER: Final = CONTRACT_FOLDER / "demo-site-data-public"


def build_public_demo_files() -> dict[str, contract.ContractModel]:
    """The demo files whose public copy differs from the demo's, by name, as the public upload makes them."""
    redactor = PublicSiteRedactor()
    public_model_by_file_name: dict[str, contract.ContractModel] = {}
    for file_name, model in build_demo().model_by_file_name.items():
        public_model = redactor.redact(model)
        if public_model.model_dump_json() != model.model_dump_json():
            public_model_by_file_name[file_name] = public_model
    return public_model_by_file_name


@pytest.mark.skipif(
    not CONTRACT_FOLDER.is_dir(), reason="docs/contract is not in this checkout (container build)"
)
def test_committed_public_demo_files_match_the_redactor() -> None:
    public_model_by_file_name = build_public_demo_files()

    assert sorted(path.name for path in PUBLIC_DEMO_FOLDER.glob("*.json")) == sorted(
        public_model_by_file_name
    )
    for file_name, model in public_model_by_file_name.items():
        assert json.loads((PUBLIC_DEMO_FOLDER / file_name).read_text(encoding="utf-8")) == json.loads(
            model.model_dump_json()
        )


def test_public_demo_differs_in_pipeline_health_and_screenshots_only() -> None:
    assert sorted(build_public_demo_files()) == ["candidates.json", "pipeline-health.json"]
