import ast
from pathlib import Path
from typing import Final

import pytest

from captures.browser_session import BROWSER_ARGUMENTS
from captures.request_policy import RequestPolicy

CODE_FOLDER: Final = Path(__file__).resolve().parent.parent
PRODUCTION_FILES: Final = (CODE_FOLDER / "capture.py", *sorted((CODE_FOLDER / "captures").glob("*.py")))
CANARY_DEFINITION_FILE: Final = CODE_FOLDER / "captures" / "request_policy.py"


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, f"{path.name} uses a relative import"
            modules.add(node.module or "")
    return modules


def _names_used(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    names |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    names |= {
        alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) for alias in node.names
    }
    return names


def test_there_are_production_files_to_check() -> None:
    assert len(PRODUCTION_FILES) > 10


@pytest.mark.parametrize("path", PRODUCTION_FILES, ids=lambda path: path.name)
def test_production_code_never_imports_the_preflight_or_the_tests(path: Path) -> None:
    for module in _imported_modules(path):
        assert module.split(".")[0] not in {"preflight", "tests"}, f"{path.name} imports {module}"


@pytest.mark.parametrize(
    "path",
    [path for path in PRODUCTION_FILES if path != CANARY_DEFINITION_FILE],
    ids=lambda path: path.name,
)
def test_production_code_never_builds_a_canary_exception(path: Path) -> None:
    assert not {"CanaryOrigin", "canary_origin"} & _names_used(path)


def test_entry_point_builds_the_policy_with_no_arguments() -> None:
    tree = ast.parse((CODE_FOLDER / "capture.py").read_text(encoding="utf-8"))
    policy_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "RequestPolicy"
    ]

    assert len(policy_calls) == 1
    assert not policy_calls[0].args
    assert not policy_calls[0].keywords


def test_policy_built_with_no_arguments_allows_nothing_on_loopback() -> None:
    policy = RequestPolicy()

    assert all(
        policy.find_block_reason_for_destination("127.0.0.1", port) is not None
        for port in (1, 80, 8000, 41000, 65535)
    )


@pytest.mark.parametrize(
    "argument",
    [
        "--disable-quic",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--deny-permission-prompts",
        "--block-new-web-contents",
    ],
)
def test_browser_keeps_the_arguments_that_close_side_doors(argument: str) -> None:
    assert argument in BROWSER_ARGUMENTS
