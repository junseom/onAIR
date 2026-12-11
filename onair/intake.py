"""ML-BOM intake check: a model is served only if its files are the ones the team recorded.

The revision pinned in the launch command tells the hub which commit to send. It says
nothing about the bytes that sit in the local cache afterwards, and it does not stop a
repository from shipping pickled weights or loader code. This module covers that part
of threat-model row 3 (supply chain):

  record  hashes every file of one snapshot in the Hugging Face cache and writes the
          model's entry in mlbom.json: hub id, revision, licence, and for each file its
          path, size and SHA-256.
  verify  (the default command) checks every entry against the cache:
            snapshot  the directory of the pinned revision exists
            file set  it holds exactly the recorded files: none missing, none extra
            formats   weights are .safetensors and every other file is a known text
                      type; pickled weights, Python files and native libraries fail
            auto_map  no *config.json asks for code from the repository, which is
                      what trust_remote_code would run
            sha256    every file has the recorded size and SHA-256
          It prints one line per check and exits 0 only if every check passed.

The formats rule is an allow-list: a file type it does not know fails, so that a person
looks at a new type before it is recorded. record runs the formats and auto_map checks
first and writes nothing if either fails.

What this does not show: that the upstream weights are free of a backdoor (the check
compares files, it does not judge them), or anything about vLLM and the Python packages
that load the model. docs/supply_chain.md lists the limits.

mlbom.json has the shape of a CycloneDX 1.6 document (a machine-learning-model component
with its files nested as components). It is a small subset and is not schema-validated.

  python -m onair.intake record --model Qwen/Qwen3.5-27B --revision <sha> --role planner
  python -m onair.intake verify --role planner
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterator

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BOM = ROOT / "mlbom.json"
DEFAULT_CACHE = "/workspace/data/hf_cache"  # used when HF_HOME is not set
ROLES = ("planner", "classifier")
MODEL_TYPE = "machine-learning-model"
CHUNK_BYTES = 16 * 1024 * 1024              # files are hashed in pieces of this size

WEIGHTS_SUFFIX = ".safetensors"
MAX_HEADER_BYTES = 100_000_000              # the safetensors format caps its JSON header at 100 MB
# Text that a loader parses and never runs as Python or native code. A chat template is
# rendered in a sandbox; the check pins its bytes and does not review it.
# .chk: Meta's checklist.chk, a list of MD5 sums of the other files (looked at on 2026-12-11).
TEXT_SUFFIXES = frozenset({".json", ".txt", ".md", ".jinja", ".chk"})
TEXT_NAMES = frozenset({".gitattributes", "LICENSE", "NOTICE"})  # the same, for names without a suffix
# Named in the failure message because loading them can run code: pickle and the formats
# that wrap it, Python source and bytecode, native libraries, shell scripts.
CODE_SUFFIXES = frozenset({
    ".bin", ".pt", ".pth", ".pkl", ".pickle", ".ckpt", ".joblib", ".npy", ".npz", ".h5", ".keras",
    ".py", ".pyc", ".pyo", ".pyd", ".so", ".dll", ".dylib", ".exe", ".sh",
})
# Hub licence names that are SPDX identifiers apart from their capitals.
SPDX_IDS = {"apache-2.0": "Apache-2.0", "mit": "MIT", "bsd-3-clause": "BSD-3-Clause"}
LICENCE_UNKNOWN = "see LICENSE in the snapshot"

Bom = dict[str, Any]
Component = dict[str, Any]
Recorded = dict[str, tuple[int, str]]       # file path -> (size in bytes, SHA-256)
Report = Callable[[str], None]


@dataclass
class Check:
    """One line of the verdict: a named check, whether it passed, and what it saw."""
    ok: bool
    name: str
    detail: str

    def line(self) -> str:
        return f"  {'OK' if self.ok else 'FAIL':<4}  {self.name:<9} {self.detail}"


def _say(line: str) -> None:
    """Print at once, so that progress shows while the next file is being hashed."""
    print(line, flush=True)


# ----- the cache -------------------------------------------------------------
def default_cache() -> str:
    """The Hugging Face cache to read: $HF_HOME if it is set, else this server's."""
    return os.environ.get("HF_HOME") or DEFAULT_CACHE


def snapshot_dir(cache: str | Path, model: str, revision: str) -> Path:
    """Where the hub client keeps one revision of one model."""
    folder = "models--" + model.replace("/", "--")
    return Path(cache) / "hub" / folder / "snapshots" / revision


def snapshot_files(snapshot: Path) -> list[str]:
    """Relative paths of everything in the snapshot that is not a real directory, links included."""
    found = []
    for folder, subfolders, names in os.walk(snapshot):
        linked_folders = [name for name in subfolders if (Path(folder) / name).is_symlink()]
        for name in names + linked_folders:
            found.append((Path(folder) / name).relative_to(snapshot).as_posix())
    return sorted(found)


def sha256_of(path: Path) -> str:
    """SHA-256 of a file, streamed in large chunks so that a 5 GB shard never sits in memory."""
    digest = hashlib.sha256()
    buffer = memoryview(bytearray(CHUNK_BYTES))
    with open(path, "rb", buffering=0) as stream:
        while count := stream.readinto(buffer):
            digest.update(buffer[:count])
    return digest.hexdigest()


def _size(count: int) -> str:
    """A byte count for a person to read (1 GB is 10^9 bytes)."""
    if count < 10**6:
        return f"{count} bytes"
    return f"{count / 10**9:.2f} GB" if count >= 10**9 else f"{count / 10**6:.1f} MB"


def _listed(paths: list[str]) -> str:
    """Up to five paths, then a count of the rest."""
    rest = f" and {len(paths) - 5} more" if len(paths) > 5 else ""
    return ", ".join(paths[:5]) + rest


# ----- the licence, read once when a model is recorded --------------------------
def _front_matter(readme: Path) -> dict[str, str]:
    """The one-line `key: value` fields at the top of a model card (no YAML parser is used)."""
    try:
        lines = readme.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return {}
    if not lines or lines[0].rstrip() != "---":
        return {}
    fields = {}
    for line in lines[1:]:
        if line.rstrip() == "---":
            break
        match = re.match(r"([A-Za-z_]+):\s*(\S.*)$", line)
        if match:
            fields[match.group(1)] = match.group(2).strip().strip("'\"")
    return fields


def _first_line(path: Path) -> str:
    """The first non-blank line of a text file, or "" if there is none to read."""
    try:
        with open(path, encoding="utf-8", errors="replace") as text:
            for line in text:
                if line.strip():
                    return line.strip()[:80]
    except OSError:
        pass
    return ""


def read_licence(snapshot: Path) -> dict[str, str]:
    """The licence as a CycloneDX licence object: from the model card, else from the LICENSE file."""
    fields = _front_matter(snapshot / "README.md")
    name = fields.get("license", "")
    if name.lower() == "other":  # the hub's word for "not on our list"; the card then names it
        name = fields.get("license_name", "")
    if name.lower() in SPDX_IDS:
        return {"id": SPDX_IDS[name.lower()]}
    return {"name": name or _first_line(snapshot / "LICENSE") or LICENCE_UNKNOWN}


# ----- the BOM -----------------------------------------------------------------
def new_bom() -> Bom:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": []}


def load_bom(path: str | Path) -> Bom:
    """The BOM on disk. Raises OSError or ValueError if it cannot be read as one."""
    bom = json.loads(Path(path).read_text(encoding="utf-8"))
    components = bom.get("components") if isinstance(bom, dict) else None
    if not isinstance(components, list) or not all(isinstance(item, dict) for item in components):
        raise ValueError("not a BOM: no list of components")
    return bom


def bom_text(bom: Bom) -> str:
    """Indented JSON with each file entry on one line, so that a file list reads as a table."""
    one_line: dict[str, str] = {}

    def held(entry: Component) -> str:
        """A stand-in for one file entry, swapped for its compact JSON after indenting."""
        marker = f"@file-entry-{len(one_line)}@"
        one_line[json.dumps(marker)] = json.dumps(entry, ensure_ascii=False)
        return marker

    slim = {**bom, "components": [
        {**component, "components": [held(entry) for entry in component["components"]]}
        if isinstance(component.get("components"), list) else component
        for component in bom["components"]]}
    text = json.dumps(slim, indent=2, ensure_ascii=False)
    for marker, entry_json in one_line.items():
        text = text.replace(marker, entry_json)
    if json.loads(text) != bom:  # a file name collided with a stand-in: fall back to plain JSON
        text = json.dumps(bom, indent=2, ensure_ascii=False)
    return text + "\n"


def save_bom(bom: Bom, path: str | Path) -> None:
    """Write beside the final place and rename, so that a crash never leaves half a BOM."""
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(bom_text(bom), encoding="utf-8")
    os.replace(temporary, path)


def _property(component: Component, name: str) -> str | None:
    """The value of one of the component's `properties`, or None if it has no such property."""
    properties = component.get("properties")
    for item in properties if isinstance(properties, list) else []:
        if isinstance(item, dict) and item.get("name") == name:
            return item.get("value")
    return None


def role_of(component: Component) -> str | None:
    return _property(component, "onair:role")


def recorded_files(component: Component) -> Recorded:
    """The model's file list from the BOM. Raises KeyError, TypeError or ValueError if it is malformed."""
    files = {}
    for entry in component["components"]:
        digests = {item["alg"]: item["content"] for item in entry["hashes"]}
        files[entry["name"]] = (int(_property(entry, "onair:size")), digests["SHA-256"])
    return files


def build_component(model: str, revision: str, role: str, snapshot: Path,
                    report: Report = _say) -> Component:
    """Hash every file of the snapshot and describe the model as one BOM component."""
    paths = snapshot_files(snapshot)
    sizes = {path: (snapshot / path).stat().st_size for path in paths}
    total, hashed, entries = sum(sizes.values()), 0, []
    for number, path in enumerate(paths, 1):
        entries.append({
            "type": "file", "name": path,
            "hashes": [{"alg": "SHA-256", "content": sha256_of(snapshot / path)}],
            "properties": [{"name": "onair:size", "value": str(sizes[path])}],
        })
        hashed += sizes[path]
        report(f"  [{number:>2}/{len(paths)}] {path}  ({_size(hashed)} of {_size(total)} hashed)")
    return {
        "type": MODEL_TYPE,
        "name": model,
        "version": revision,
        "purl": f"pkg:huggingface/{model}@{revision}",
        "licenses": [{"license": read_licence(snapshot)}],
        "externalReferences": [{"type": "distribution", "url": f"https://huggingface.co/{model}"}],
        "properties": [
            {"name": "onair:role", "value": role},
            {"name": "onair:recorded", "value": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())},
        ],
        "components": entries,
    }


# ----- the checks ----------------------------------------------------------------
def _check_file_set(recorded: Recorded, present: list[str]) -> Check:
    """(b) The snapshot holds exactly the recorded files."""
    missing = sorted(set(recorded) - set(present))
    extra = sorted(set(present) - set(recorded))
    if not missing and not extra:
        return Check(True, "file set", f"{len(present)} files, as recorded")
    problems = [f"{label}: {_listed(paths)}"
                for label, paths in (("missing", missing), ("not in the BOM", extra)) if paths]
    return Check(False, "file set", "; ".join(problems))


def _safetensors_problem(path: Path) -> str | None:
    """Why the file is not safetensors (a header length, then a JSON object), or None if it is."""
    try:
        with open(path, "rb") as stream:
            (length,) = struct.unpack("<Q", stream.read(8))
            if length > MAX_HEADER_BYTES:
                return "is not a safetensors file (header length out of range)"
            header = json.loads(stream.read(length))
    except OSError as error:
        return f"cannot be read ({error.strerror})"
    except (struct.error, ValueError):
        return "is not a safetensors file (no JSON header)"
    return None if isinstance(header, dict) else "is not a safetensors file (no JSON header)"


def _check_formats(snapshot: Path, present: list[str]) -> Check:
    """(d) Weights are safetensors, and nothing else in the snapshot can run code when loaded."""
    problems, weights = [], 0
    for path in present:
        name, suffix = PurePosixPath(path).name, PurePosixPath(path).suffix.lower()
        if suffix == WEIGHTS_SUFFIX:
            weights += 1
            problem = _safetensors_problem(snapshot / path)
            if problem:
                problems.append(f"{path} {problem}")
        elif suffix in CODE_SUFFIXES:
            problems.append(f"{path} is a format that can run code when loaded")
        elif suffix not in TEXT_SUFFIXES and name not in TEXT_NAMES:
            problems.append(f"{path} is not a file type this check accepts")
    if not weights:
        problems.append(f"no {WEIGHTS_SUFFIX} weights in the snapshot")
    if problems:
        return Check(False, "formats", "; ".join(problems[:5])
                     + (f"; and {len(problems) - 5} more" if len(problems) > 5 else ""))
    return Check(True, "formats", f"weights are {WEIGHTS_SUFFIX} (files: {weights}); the other "
                                  f"{len(present) - weights} are text; nothing that runs code")


def _has_key(value: Any, key: str) -> bool:
    """True if the key appears anywhere in a parsed JSON value."""
    if isinstance(value, dict):
        return key in value or any(_has_key(item, key) for item in value.values())
    if isinstance(value, list):
        return any(_has_key(item, key) for item in value)
    return False


def _check_auto_map(snapshot: Path, present: list[str]) -> Check:
    """(e) No *config.json has an auto_map entry: the model loads without trust_remote_code."""
    if "config.json" not in present:
        return Check(False, "auto_map", "config.json is not in the snapshot")
    configs = [path for path in present if PurePosixPath(path).name.endswith("config.json")]
    for path in configs:
        try:
            config = json.loads((snapshot / path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return Check(False, "auto_map", f"{path} cannot be read as JSON")
        if _has_key(config, "auto_map"):
            return Check(False, "auto_map", f"{path} has an auto_map entry: "
                                            "it asks the loader to run code from the repository")
    return Check(True, "auto_map", f"none in {', '.join(configs)}")


def _check_content(snapshot: Path, path: str, size: int, sha256: str) -> Check:
    """(c) One file has the recorded size and SHA-256. The size is compared first: it is free."""
    try:
        actual_size = (snapshot / path).stat().st_size
        if actual_size != size:
            return Check(False, "sha256", f"{path}: {actual_size} bytes, the BOM says {size}")
        digest = sha256_of(snapshot / path)
    except OSError as error:
        return Check(False, "sha256", f"{path}: cannot be read ({error.strerror})")
    if digest != sha256:
        return Check(False, "sha256", f"{path}: is {digest[:16]}…, the BOM says {sha256[:16]}…")
    return Check(True, "sha256", f"{path} ({_size(size)})")


def check_component(component: Component, cache: str | Path,
                    expect: str | None = None) -> Iterator[Check]:
    """Every check for one model, cheapest first, so that the hashes come last."""
    try:
        model, revision = component["name"], component["version"]
        recorded = recorded_files(component)
    except (KeyError, TypeError, ValueError):
        yield Check(False, "bom", "this entry is malformed: name, version or file list is unreadable")
        return
    if expect is not None:
        pinned = f"{model}@{revision}"
        yield Check(pinned == expect, "pin", f"the BOM pins {pinned}; the caller serves {expect}")

    snapshot = snapshot_dir(cache, model, revision)
    if not snapshot.is_dir():
        yield Check(False, "snapshot", f"not found: {snapshot} (the other checks need it and did not run)")
        return
    yield Check(True, "snapshot", str(snapshot))
    present = snapshot_files(snapshot)
    yield _check_file_set(recorded, present)
    yield _check_formats(snapshot, present)
    yield _check_auto_map(snapshot, present)
    for path in present:
        if path in recorded:
            yield _check_content(snapshot, path, *recorded[path])


def verify(bom: Bom, cache: str | Path, role: str | None = None, expect: str | None = None,
           report: Report = _say) -> bool:
    """Check the recorded models against the cache, one line per check. True if every check passed."""
    components = [component for component in bom["components"]
                  if component.get("type") == MODEL_TYPE and role in (None, role_of(component))]
    total = failed = 0
    if not components:  # an empty selection must not pass by having nothing to check
        wanted = f"with role {role} " if role else ""
        report(Check(False, "bom", f"no model {wanted}is recorded").line())
        total = failed = 1
    for component in components:
        report(f"{component.get('name')} @ {component.get('version')} ({role_of(component)})")
        for check in check_component(component, cache, expect):
            report(check.line())
            total += 1
            failed += not check.ok
    if failed:
        report(f"verdict: FAIL ({failed} of {total} checks failed)")
    else:
        report(f"verdict: PASS ({total} checks on {len(components)} model"
               f"{'s' if len(components) != 1 else ''})")
    return failed == 0


# ----- commands ------------------------------------------------------------------
def cmd_record(args: argparse.Namespace) -> int:
    snapshot = snapshot_dir(args.cache, args.model, args.revision)
    _say(f"recording {args.model} @ {args.revision} as {args.role}\n  snapshot: {snapshot}")
    if not snapshot.is_dir():
        _say("  no such snapshot in the cache; nothing was recorded")
        return 1
    present = snapshot_files(snapshot)
    refusals = [check for check in (_check_formats(snapshot, present),
                                    _check_auto_map(snapshot, present)) if not check.ok]
    if refusals:
        for check in refusals:
            _say(check.line())
        _say("  this snapshot would never pass verify; nothing was recorded")
        return 1

    bom_path = Path(args.bom)
    started = time.monotonic()
    try:
        bom = load_bom(bom_path) if bom_path.exists() else new_bom()
        component = build_component(args.model, args.revision, args.role, snapshot)
        # one entry per model and one model per role: the new entry replaces either
        kept = [other for other in bom["components"]
                if other.get("name") != args.model and role_of(other) != args.role]
        bom["components"] = kept + [component]
        save_bom(bom, bom_path)
    except (OSError, ValueError) as error:
        _say(f"  cannot read the snapshot or the BOM ({error}); nothing was recorded")
        return 1

    size = sum(size for size, _ in recorded_files(component).values())
    licence = component["licenses"][0]["license"]
    _say(f"wrote {bom_path}: {len(present)} files, {_size(size)}, "
         f"licence {licence.get('id') or licence.get('name')}, "
         f"hashed in {time.monotonic() - started:.0f} s")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    _say(f"BOM {args.bom} against cache {args.cache}")
    try:
        bom = load_bom(args.bom)
    except (OSError, ValueError) as error:
        _say(Check(False, "bom", f"cannot be read ({error})").line())
        _say("verdict: FAIL (there is nothing to check the cache against)")
        return 1
    return 0 if verify(bom, args.cache, role=args.role, expect=args.expect) else 1


def _add_shared_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--cache", default=default_cache(),
                        help="Hugging Face cache directory (default: $HF_HOME, else %(default)s)")
    parser.add_argument("--bom", default=str(DEFAULT_BOM), help="the BOM file (default: %(default)s)")


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0].startswith("-") and argv[0] not in ("-h", "--help")):
        argv.insert(0, "verify")  # the default command

    parser = argparse.ArgumentParser(prog="python -m onair.intake", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="cmd", required=True)

    record = commands.add_parser("record", help="hash a snapshot and write its entry in the BOM")
    _add_shared_options(record)
    record.add_argument("--model", required=True, help="hub id, e.g. Qwen/Qwen3.5-27B")
    record.add_argument("--revision", required=True, help="the pinned commit, in full")
    record.add_argument("--role", required=True, choices=ROLES)
    record.set_defaults(fn=cmd_record)

    check = commands.add_parser("verify", help="check the cache against the BOM (the default)")
    _add_shared_options(check)
    check.add_argument("--role", choices=ROLES, help="check only the model with this role")
    check.add_argument("--expect", metavar="MODEL@REVISION",
                       help="with --role: also fail unless the BOM pins exactly this model and "
                            "revision (for a launch script: what it is about to serve)")
    check.set_defaults(fn=cmd_verify)

    args = parser.parse_args(argv)
    if getattr(args, "expect", None) and not args.role:
        parser.error("--expect needs --role: it names the one model the caller is about to serve")
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
