from __future__ import annotations

import re
import unittest
from pathlib import Path

REPOSITORY_FOLDER = Path(__file__).resolve().parents[3]
KNOWN_DOCKERFILES = {
    "deploy/jetson/docker/clip-export.Dockerfile",
    "deploy/jetson/docker/pipeline.Dockerfile",
    "deploy/jetson/docker/site.Dockerfile",
    "deploy/jetson/docker/vpn/Dockerfile",
    "sandbox/capture.Dockerfile",
}
HASHED_REQUIREMENT_FILES = ("sandbox/requirements.txt", "deploy/jetson/docker/clip-export/requirements.txt")
UNHASHED_INDEX_URL = "--index-url https://download.pytorch.org/whl/cpu"
UNHASHED_DOCKERFILE = "deploy/jetson/docker/clip-export.Dockerfile"
REQUIREMENT_NAME = re.compile(r"^[A-Za-z0-9._-]+")
PINNED_REQUIREMENT = re.compile(r"^[A-Za-z0-9._-]+==[A-Za-z0-9.+!-]+$")


def dockerfile_paths() -> list[str]:
    """Every Dockerfile under deploy/ and sandbox/, relative to the repository."""
    paths = [
        *(REPOSITORY_FOLDER / "deploy").rglob("*Dockerfile"),
        *(REPOSITORY_FOLDER / "sandbox").glob("*Dockerfile"),
    ]
    return sorted(path.relative_to(REPOSITORY_FOLDER).as_posix() for path in paths)


def run_commands(dockerfile: str) -> list[str]:
    """Each shell command of a Dockerfile's RUN instructions, its continued lines joined."""
    lines = [line for line in dockerfile.splitlines() if not line.lstrip().startswith("#")]
    commands: list[str] = []
    for line in "\n".join(lines).replace("\\\n", " ").splitlines():
        instruction = re.match(r"\s*RUN\s+(.*)", line)
        if instruction is not None:
            commands.extend(" ".join(part.split()) for part in re.split(r"&&|\|\||;", instruction.group(1)))
    return commands


def toml_strings(text: str, table: str, key: str) -> list[str]:
    """The strings of one array in one table of a TOML file (Python 3.10 on the host has no tomllib)."""
    section = re.search(rf"^\[{re.escape(table)}\]\n(.*?)(?=^\[|\Z)", text, re.MULTILINE | re.DOTALL)
    if section is None:
        return []
    array = re.search(rf"^{re.escape(key)}\s*=\s*\[(.*?)\]", section.group(1), re.MULTILINE | re.DOTALL)
    return [] if array is None else re.findall(r'"([^"]*)"', array.group(1))


class DockerfilePinTests(unittest.TestCase):
    def test_every_dockerfile_is_checked(self) -> None:
        self.assertEqual(set(dockerfile_paths()), KNOWN_DOCKERFILES)

    def test_every_pip_install_checks_hashes_but_pytorchs_exact_cpu_wheels(self) -> None:
        unhashed_installs = []
        for relative_path in dockerfile_paths():
            for command in run_commands((REPOSITORY_FOLDER / relative_path).read_text(encoding="utf-8")):
                if re.search(r"\bpip3?\b.*\binstall\b", command) is None or "--require-hashes" in command:
                    continue
                unhashed_installs.append((relative_path, command))
        self.assertEqual(len(unhashed_installs), 1, unhashed_installs)
        relative_path, command = unhashed_installs[0]
        self.assertEqual(relative_path, UNHASHED_DOCKERFILE)
        self.assertIn(UNHASHED_INDEX_URL, command)
        self.assertIn("--no-deps", command)
        words = [word for word in command.split() if not word.startswith("-") and "/" not in word]
        packages = words[words.index("install") + 1 :]
        self.assertEqual(
            {REQUIREMENT_NAME.match(package).group(0) for package in packages}, {"torch", "torchvision"}
        )
        for package in packages:
            self.assertRegex(package, PINNED_REQUIREMENT)

    def test_hashed_requirement_files_pin_every_package_with_its_hashes(self) -> None:
        for relative_path in HASHED_REQUIREMENT_FILES:
            text = (REPOSITORY_FOLDER / relative_path).read_text(encoding="utf-8").replace("\\\n", " ")
            requirements = [
                line.split()
                for line in text.splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            ]
            self.assertTrue(requirements, relative_path)
            for words in requirements:
                self.assertRegex(words[0], PINNED_REQUIREMENT, relative_path)
                self.assertTrue(any(word.startswith("--hash=sha256:") for word in words[1:]), words[0])


class BuildBackendPinTests(unittest.TestCase):
    def test_every_build_requirement_of_the_backend_has_an_exact_build_constraint(self) -> None:
        pyproject = (REPOSITORY_FOLDER / "backend" / "pyproject.toml").read_text(encoding="utf-8")
        constraints = toml_strings(pyproject, "tool.uv", "build-constraint-dependencies")
        for constraint in constraints:
            self.assertRegex(constraint, PINNED_REQUIREMENT)
        constrained_names = {REQUIREMENT_NAME.match(constraint).group(0) for constraint in constraints}
        for requirement in toml_strings(pyproject, "build-system", "requires"):
            self.assertIn(REQUIREMENT_NAME.match(requirement).group(0), constrained_names)

    def test_the_lock_holds_the_same_build_constraints(self) -> None:
        pyproject = (REPOSITORY_FOLDER / "backend" / "pyproject.toml").read_text(encoding="utf-8")
        lock = (REPOSITORY_FOLDER / "backend" / "uv.lock").read_text(encoding="utf-8")
        manifest = re.search(
            r"^\[manifest\]\nbuild-constraints = \[\n(.*?)^\]", lock, re.MULTILINE | re.DOTALL
        )
        self.assertIsNotNone(manifest)
        locked = re.findall(
            r'\{ name = "([^"]+)", specifier = "([^"]+)" \}', manifest.group(1) if manifest else ""
        )
        constraints = toml_strings(pyproject, "tool.uv", "build-constraint-dependencies")
        self.assertEqual(sorted(name + specifier for name, specifier in locked), sorted(constraints))


if __name__ == "__main__":
    unittest.main()
