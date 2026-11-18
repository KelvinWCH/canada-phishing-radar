import ast
from pathlib import Path
from typing import Final

import pytest

PACKAGE_ROOT: Final = Path(__file__).resolve().parents[2] / "src" / "phishing_radar"

FEATURES: Final = frozenset(
    {
        "assessments",
        "brand_matching",
        "brands",
        "campaigns",
        "candidates",
        "captures",
        "certificates",
        "common",
        "device",
        "evidence",
        "feeds",
        "http",
        "lookalikes",
        "public_site",
        "regulators",
        "scoring",
        "site",
        "storage",
        "training",
        "vpn",
    }
)
APP: Final = "app"
LAYERS: Final = ("models", "interfaces", "jobs")
ADAPTERS: Final = "adapters"
ALLOWED_LAYERS_BY_LAYER: Final[dict[str, frozenset[str]]] = {
    "models": frozenset({"models"}),
    "interfaces": frozenset({"models", "interfaces"}),
    "jobs": frozenset({"models", "interfaces", "jobs"}),
    ADAPTERS: frozenset({"models", "interfaces", ADAPTERS}),
}
ADAPTER_DEPENDENCIES_BY_FEATURE: Final[dict[str, frozenset[str]]] = {
    "assessments": frozenset({"lookalikes"}),
    "captures": frozenset({"evidence"}),
    "public_site": frozenset({"site"}),
    "regulators": frozenset({"feeds"}),
    "scoring": frozenset({"lookalikes"}),
    "training": frozenset({"lookalikes", "scoring"}),
}


def _module_parts(path: Path) -> tuple[str, ...]:
    return path.relative_to(PACKAGE_ROOT).with_suffix("").parts


def _layer_of(parts: tuple[str, ...]) -> str:
    return parts[1] if len(parts) > 2 and parts[1] in LAYERS else ADAPTERS


def _resolves_to_module(parts: tuple[str, ...]) -> bool:
    return PACKAGE_ROOT.joinpath(*parts).with_suffix(".py").is_file()


def _imported_project_modules(path: Path) -> set[tuple[str, ...]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported: set[tuple[str, ...]] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            names = [node.module]
            for alias in node.names:
                if _resolves_to_module((*node.module.split(".")[1:], alias.name)):
                    names = [f"{node.module}.{alias.name}" for alias in node.names]
                    break
        else:
            continue
        imported.update(tuple(name.split(".")[1:]) for name in names if name.startswith("phishing_radar."))
    return imported


def _project_modules() -> list[Path]:
    return sorted(path for path in PACKAGE_ROOT.rglob("*.py") if path.parent != PACKAGE_ROOT)


def _problem_with(feature: str, layer: str, imported: tuple[str, ...]) -> str | None:
    imported_feature, imported_layer = imported[0], _layer_of(imported)
    if imported_feature == APP:
        return "only app imports app"
    if imported_layer not in ALLOWED_LAYERS_BY_LAYER[layer]:
        return f"{layer} may not import {imported_layer}"
    is_other_feature_adapter = imported_layer == ADAPTERS and imported_feature != feature
    if is_other_feature_adapter and imported_feature not in ADAPTER_DEPENDENCIES_BY_FEATURE.get(feature, ()):
        return f"not an adapter dependency of {feature}"
    return None


def _forbidden_imports(path: Path) -> list[str]:
    parts = _module_parts(path)
    feature, layer = parts[0], _layer_of(parts)
    return [
        f"{'.'.join(imported)} ({problem})"
        for imported in sorted(_imported_project_modules(path))
        if (problem := _problem_with(feature, layer, imported)) is not None
    ]


@pytest.mark.parametrize("feature", sorted(FEATURES))
def test_feature_imports_only_what_its_layers_allow(feature: str) -> None:
    problems = {
        str(path.relative_to(PACKAGE_ROOT)): forbidden
        for path in _project_modules()
        if _module_parts(path)[0] == feature and (forbidden := _forbidden_imports(path))
    }

    assert not problems


def test_every_package_is_a_feature_or_app() -> None:
    packages = {path.parent.name for path in PACKAGE_ROOT.glob("*/__init__.py")}

    assert packages == FEATURES | {APP}


def test_features_hold_only_layer_folders() -> None:
    folders = {
        str(path.relative_to(PACKAGE_ROOT))
        for path in PACKAGE_ROOT.glob("*/*/__init__.py")
        if path.parent.name not in LAYERS
    }

    assert not folders


def test_adapter_dependencies_name_features_and_have_no_cycle() -> None:
    def reaches(start: str, target: str, seen: frozenset[str]) -> bool:
        dependencies = ADAPTER_DEPENDENCIES_BY_FEATURE.get(start, frozenset())
        return target in dependencies or any(
            reaches(dependency, target, seen | {dependency}) for dependency in dependencies - seen
        )

    named = set(ADAPTER_DEPENDENCIES_BY_FEATURE).union(*ADAPTER_DEPENDENCIES_BY_FEATURE.values())

    assert named <= FEATURES
    assert not [feature for feature in FEATURES if reaches(feature, feature, frozenset())]
