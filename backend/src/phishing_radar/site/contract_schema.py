import json
from typing import Final

from pydantic.json_schema import models_json_schema

from phishing_radar.site.contract import FILE_MODEL_BY_NAME, SCHEMA_VERSION

SCHEMA_TITLE: Final = "PhishingRadarSiteData"


def contract_schema_json() -> str:
    """The JSON Schema of every site file, with each type under ``$defs`` by its contract name."""
    _, schema = models_json_schema(
        [(model, "serialization") for model in FILE_MODEL_BY_NAME.values()],
        title=SCHEMA_TITLE,
        ref_template="#/$defs/{model}",
    )
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["description"] = (
        f"Site data contract, schema version {SCHEMA_VERSION}. Generated from "
        "backend/src/phishing_radar/site/contract.py; do not edit by hand."
    )
    return json.dumps(schema, indent=2, sort_keys=True) + "\n"
