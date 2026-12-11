"""The ML-BOM intake check, against a small fake Hugging Face cache (no model, no network)."""
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from onair import intake

ROOT = Path(__file__).resolve().parent.parent
MODEL, REVISION = "acme/tiny-planner", "0123456789abcdef0123456789abcdef01234567"


def safetensors(payload: bytes = b"\x00" * 8) -> bytes:
    """A minimal file in the safetensors layout: header length, JSON header, tensor bytes."""
    header = json.dumps({"w": {"dtype": "F32", "shape": [len(payload) // 4],
                               "data_offsets": [0, len(payload)]}}).encode()
    return struct.pack("<Q", len(header)) + header + payload


CLEAN = {
    ".gitattributes": b"*.safetensors filter=lfs diff=lfs merge=lfs -text\n",
    "LICENSE": b"\n   Apache License\n   Version 2.0, January 2004\n",
    "README.md": b"---\nlibrary_name: transformers\nlicense: apache-2.0\n---\n# tiny planner\n",
    "config.json": b'{"architectures": ["TinyModel"], "model_type": "tiny"}',
    "tokenizer_config.json": b'{"tokenizer_class": "TinyTokenizer"}',
    "vocab/merges.txt": b"a b\n",
    "model.safetensors": safetensors(),
}


def write_files(cache: Path, files: dict, model: str = MODEL, revision: str = REVISION) -> Path:
    """Lay files out as the hub client does: content in blobs/, links to it in snapshots/<revision>/."""
    repo = cache / "hub" / ("models--" + model.replace("/", "--"))
    snapshot = repo / "snapshots" / revision
    (repo / "blobs").mkdir(parents=True, exist_ok=True)
    snapshot.mkdir(parents=True, exist_ok=True)
    for path, content in files.items():
        blob = repo / "blobs" / hashlib.sha1(f"{revision}/{path}".encode()).hexdigest()
        blob.write_bytes(content)
        link = snapshot / path
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to(os.path.relpath(blob, link.parent))
    return snapshot


def record(cache: Path, bom: Path, model: str = MODEL, revision: str = REVISION,
           role: str = "planner") -> int:
    return intake.main(["record", "--model", model, "--revision", revision, "--role", role,
                        "--cache", str(cache), "--bom", str(bom)])


def verify(cache: Path, bom: Path, *options: str) -> int:
    return intake.main(["verify", "--cache", str(cache), "--bom", str(bom), *options])


def record_unchecked(cache: Path, bom: Path, snapshot: Path) -> None:
    """Put a snapshot in the BOM as it is, without the refusals of `record`."""
    component = intake.build_component(MODEL, REVISION, "planner", snapshot, report=lambda _: None)
    intake.save_bom({**intake.new_bom(), "components": [component]}, bom)


def lines(capsys, status: str) -> list[str]:
    """The check lines with this status (OK or FAIL) printed since the last call."""
    return [line for line in capsys.readouterr().out.splitlines() if line.startswith(f"  {status}")]


@pytest.fixture
def recorded(tmp_path, capsys):
    """A clean snapshot in a fake cache, recorded in a BOM: (cache, bom, snapshot)."""
    cache, bom = tmp_path / "cache", tmp_path / "mlbom.json"
    snapshot = write_files(cache, CLEAN)
    assert record(cache, bom) == 0
    capsys.readouterr()
    return cache, bom, snapshot


# ----- a clean snapshot ------------------------------------------------------------
def test_clean_snapshot_verifies(recorded, capsys):
    cache, bom, _ = recorded
    assert verify(cache, bom) == 0
    out = capsys.readouterr().out
    assert "verdict: PASS" in out and "FAIL" not in out
    # snapshot, file set, formats, auto_map, and one sha256 line per file
    assert out.count("  OK  ") == 4 + len(CLEAN)
    assert verify(cache, bom, "--role", "planner", "--expect", f"{MODEL}@{REVISION}") == 0


def test_verify_is_the_default_command(recorded):
    cache, bom, _ = recorded
    assert intake.main(["--cache", str(cache), "--bom", str(bom)]) == 0
    (cache / "hub").rename(cache / "gone")
    assert intake.main(["--cache", str(cache), "--bom", str(bom)]) == 1


def test_bom_has_the_cyclonedx_shape(recorded):
    _, bom, _ = recorded
    document = json.loads(bom.read_text(encoding="utf-8"))
    assert (document["bomFormat"], document["specVersion"]) == ("CycloneDX", "1.6")
    (component,) = document["components"]
    assert component["type"] == "machine-learning-model"
    assert (component["name"], component["version"]) == (MODEL, REVISION)
    assert component["purl"] == f"pkg:huggingface/{MODEL}@{REVISION}"
    assert component["licenses"] == [{"license": {"id": "Apache-2.0"}}]
    assert component["externalReferences"][0]["url"] == f"https://huggingface.co/{MODEL}"
    assert intake.role_of(component) == "planner"
    files = intake.recorded_files(component)
    assert sorted(files) == sorted(CLEAN)                       # paths are relative, subfolder included
    weights = CLEAN["model.safetensors"]
    assert files["model.safetensors"] == (len(weights), hashlib.sha256(weights).hexdigest())
    # each file entry is one line of the file, so that the list reads as a table
    assert sum(line.lstrip().startswith('{"type": "file"') for line in bom.read_text().splitlines()) == len(CLEAN)


# ----- (c) content ----------------------------------------------------------------
def test_changed_byte_fails(recorded, capsys):
    cache, bom, snapshot = recorded
    blob = (snapshot / "model.safetensors").resolve()
    content = bytearray(blob.read_bytes())
    content[-1] ^= 1                                            # same size, one bit of one weight
    blob.write_bytes(bytes(content))
    assert verify(cache, bom) == 1
    failed = lines(capsys, "FAIL")
    assert len(failed) == 1 and "sha256" in failed[0] and "model.safetensors" in failed[0]


def test_changed_size_fails(recorded, capsys):
    cache, bom, snapshot = recorded
    with open((snapshot / "vocab/merges.txt").resolve(), "ab") as blob:
        blob.write(b"c d\n")
    assert verify(cache, bom) == 1
    failed = lines(capsys, "FAIL")
    assert len(failed) == 1 and "vocab/merges.txt: 8 bytes, the BOM says 4" in failed[0]


def test_link_swapped_to_other_content_fails(recorded, capsys):
    cache, bom, snapshot = recorded
    (snapshot / "model.safetensors").unlink()
    (snapshot / "model.safetensors").write_bytes(safetensors(b"\x01" * 8))   # valid format, other weights
    assert verify(cache, bom) == 1
    assert any("sha256" in line and "model.safetensors" in line for line in lines(capsys, "FAIL"))


# ----- (b) file set and (d) formats -------------------------------------------------
@pytest.mark.parametrize("path", ["pytorch_model.bin", "modeling_tiny.py", "lib/ops.so", "weights.PT"])
def test_extra_code_file_fails(recorded, capsys, path):
    cache, bom, _ = recorded
    write_files(cache, {path: b"\x80\x04N."})
    assert verify(cache, bom) == 1
    failed = "\n".join(lines(capsys, "FAIL"))
    assert f"not in the BOM: {path}" in failed
    assert f"{path} is a format that can run code when loaded" in failed


def test_extra_harmless_file_still_fails(recorded, capsys):
    cache, bom, _ = recorded
    write_files(cache, {"notes.txt": b"added after the review\n"})
    assert verify(cache, bom) == 1
    failed = lines(capsys, "FAIL")
    assert len(failed) == 1 and "not in the BOM: notes.txt" in failed[0]


def test_missing_file_fails(recorded, capsys):
    cache, bom, snapshot = recorded
    (snapshot / "tokenizer_config.json").unlink()
    assert verify(cache, bom) == 1
    failed = lines(capsys, "FAIL")
    assert len(failed) == 1 and "missing: tokenizer_config.json" in failed[0]


def test_recorded_code_file_still_fails(tmp_path, capsys):
    """The formats check does not rely on the file set: a pickle that is in the BOM fails too."""
    cache, bom = tmp_path / "cache", tmp_path / "mlbom.json"
    snapshot = write_files(cache, {**CLEAN, "pytorch_model.bin": b"\x80\x04N."})
    record_unchecked(cache, bom, snapshot)
    assert verify(cache, bom) == 1
    failed = lines(capsys, "FAIL")
    assert len(failed) == 1 and "formats" in failed[0] and "pytorch_model.bin" in failed[0]


def test_unknown_file_type_fails(tmp_path, capsys):
    cache, bom = tmp_path / "cache", tmp_path / "mlbom.json"
    snapshot = write_files(cache, {**CLEAN, "model.gguf": b"GGUF"})
    record_unchecked(cache, bom, snapshot)
    assert verify(cache, bom) == 1
    assert "model.gguf is not a file type this check accepts" in "\n".join(lines(capsys, "FAIL"))


def test_pickle_named_safetensors_fails(tmp_path, capsys):
    cache, bom = tmp_path / "cache", tmp_path / "mlbom.json"
    snapshot = write_files(cache, {**CLEAN, "model.safetensors": b"\x80\x04\x95\x10\x00\x00\x00\x00\x00\x00\x00N."})
    record_unchecked(cache, bom, snapshot)
    assert verify(cache, bom) == 1
    failed = lines(capsys, "FAIL")
    assert len(failed) == 1 and "model.safetensors is not a safetensors file" in failed[0]


# ----- (a) snapshot -----------------------------------------------------------------
def test_missing_snapshot_fails(recorded, capsys):
    cache, bom, _ = recorded
    empty = cache.parent / "empty-cache"
    assert verify(empty, bom) == 1
    out = capsys.readouterr().out
    assert f"FAIL  snapshot  not found: {empty}" in out and "verdict: FAIL (1 of 1 checks failed)" in out


def test_missing_snapshot_fails_without_a_traceback(recorded):
    """The same through the real entry point, as the launch script calls it."""
    cache, bom, _ = recorded
    done = subprocess.run(
        [sys.executable, "-m", "onair.intake", "verify", "--role", "planner",
         "--cache", str(cache.parent / "empty-cache"), "--bom", str(bom)],
        cwd=ROOT, capture_output=True, text=True)
    assert done.returncode == 1
    assert "FAIL  snapshot" in done.stdout and "verdict: FAIL" in done.stdout
    assert "Traceback" not in done.stdout + done.stderr


def test_snapshot_without_weights_fails(recorded, capsys):
    """A model whose weights are not downloaded yet: only the licence and the model card are there."""
    cache, bom, snapshot = recorded
    for path in CLEAN:
        if path not in ("LICENSE", "README.md"):
            (snapshot / path).unlink()
    assert verify(cache, bom) == 1
    failed = "\n".join(lines(capsys, "FAIL"))
    assert "missing: " in failed and "model.safetensors" in failed
    assert "no .safetensors weights in the snapshot" in failed
    assert "config.json is not in the snapshot" in failed


def test_link_to_a_blob_that_is_gone_fails(recorded, capsys):
    cache, bom, snapshot = recorded
    (snapshot / "model.safetensors").resolve().unlink()         # the link stays, its target does not
    assert verify(cache, bom) == 1
    failed = "\n".join(lines(capsys, "FAIL"))
    assert "sha256    model.safetensors: cannot be read" in failed


# ----- (e) auto_map -----------------------------------------------------------------
@pytest.mark.parametrize("path, content", [
    ("config.json", {"model_type": "tiny", "auto_map": {"AutoModel": "modeling_tiny.TinyModel"}}),
    ("tokenizer_config.json", {"auto_map": {"AutoTokenizer": ["tokenization_tiny.Tok", None]}}),
    ("config.json", {"model_type": "tiny", "text_config": {"auto_map": {}}}),
])
def test_auto_map_fails(tmp_path, capsys, path, content):
    cache, bom = tmp_path / "cache", tmp_path / "mlbom.json"
    snapshot = write_files(cache, {**CLEAN, path: json.dumps(content).encode()})
    record_unchecked(cache, bom, snapshot)                      # the hashes match: only auto_map is wrong
    assert verify(cache, bom) == 1
    failed = lines(capsys, "FAIL")
    assert len(failed) == 1 and f"auto_map  {path} has an auto_map entry" in failed[0]


def test_config_that_is_not_json_fails(tmp_path, capsys):
    cache, bom = tmp_path / "cache", tmp_path / "mlbom.json"
    snapshot = write_files(cache, {**CLEAN, "config.json": b"{not json"})
    record_unchecked(cache, bom, snapshot)
    assert verify(cache, bom) == 1
    assert "config.json cannot be read as JSON" in "\n".join(lines(capsys, "FAIL"))


# ----- record -----------------------------------------------------------------------
@pytest.mark.parametrize("bad", [
    {"pytorch_model.bin": b"\x80\x04N."},
    {"modeling_tiny.py": b"import os\n"},
    {"config.json": b'{"auto_map": {"AutoModel": "modeling_tiny.TinyModel"}}'},
    {"model.safetensors": b"not safetensors"},
])
def test_record_refuses_what_verify_would_fail(tmp_path, capsys, bad):
    cache, bom = tmp_path / "cache", tmp_path / "mlbom.json"
    write_files(cache, {**CLEAN, **bad})
    assert record(cache, bom) == 1
    assert "nothing was recorded" in capsys.readouterr().out
    assert not bom.exists()


def test_record_without_a_snapshot_writes_nothing(tmp_path, capsys):
    assert record(tmp_path / "cache", tmp_path / "mlbom.json") == 1
    assert "no such snapshot" in capsys.readouterr().out
    assert not (tmp_path / "mlbom.json").exists()


def test_record_keeps_one_entry_per_model_and_per_role(recorded):
    cache, bom, _ = recorded
    other = "f" * 40
    write_files(cache, CLEAN, revision=other)
    assert record(cache, bom, revision=other) == 0              # the same model at a new revision
    write_files(cache, CLEAN, model="acme/tiny-guard")
    assert record(cache, bom, model="acme/tiny-guard", role="classifier") == 0
    components = intake.load_bom(bom)["components"]
    assert [(c["name"], c["version"], intake.role_of(c)) for c in components] == [
        (MODEL, other, "planner"), ("acme/tiny-guard", REVISION, "classifier")]

    write_files(cache, CLEAN, model="acme/other-planner")
    assert record(cache, bom, model="acme/other-planner") == 0  # another model takes the planner role
    components = intake.load_bom(bom)["components"]
    assert [(c["name"], intake.role_of(c)) for c in components] == [
        ("acme/tiny-guard", "classifier"), ("acme/other-planner", "planner")]
    assert verify(cache, bom) == 0


# ----- which entries are checked ---------------------------------------------------------
def test_a_role_with_no_entry_fails(recorded, capsys):
    cache, bom, _ = recorded
    assert verify(cache, bom, "--role", "planner") == 0
    capsys.readouterr()
    assert verify(cache, bom, "--role", "classifier") == 1     # nothing to check is not a pass
    assert "no model with role classifier is recorded" in capsys.readouterr().out


def test_expect_ties_the_check_to_what_is_served(recorded, capsys):
    cache, bom, _ = recorded
    assert verify(cache, bom, "--role", "planner", "--expect", f"{MODEL}@{'f' * 40}") == 1
    failed = lines(capsys, "FAIL")
    assert len(failed) == 1 and "pin" in failed[0]
    with pytest.raises(SystemExit):                             # --expect names one model: it needs --role
        verify(cache, bom, "--expect", f"{MODEL}@{REVISION}")


@pytest.mark.parametrize("content", [None, "{not json", "[]", '{"components": "none"}',
                                     '{"components": [{"type": "machine-learning-model"}]}'])
def test_unreadable_bom_fails(recorded, capsys, content):
    cache, bom, _ = recorded
    bom.unlink()
    if content is not None:
        bom.write_text(content, encoding="utf-8")
    assert verify(cache, bom) == 1
    out = capsys.readouterr().out
    assert "FAIL  bom" in out and "verdict: FAIL" in out


# ----- the licence ------------------------------------------------------------------------
@pytest.mark.parametrize("files, expected", [
    ({"README.md": b"---\nlicense: apache-2.0\n---\n"}, {"id": "Apache-2.0"}),
    ({"README.md": b"---\nextra_gated_prompt: >-\n  license: mit\nlicense: other\nlicense_name: llama4\n---\n"},
     {"name": "llama4"}),
    ({"README.md": b"# no front matter\nlicense: mit\n", "LICENSE": b"\nTINY COMMUNITY LICENSE\nterms\n"},
     {"name": "TINY COMMUNITY LICENSE"}),
    ({"config.json": b"{}"}, {"name": "see LICENSE in the snapshot"}),
])
def test_licence_is_read_from_the_snapshot(tmp_path, files, expected):
    assert intake.read_licence(write_files(tmp_path, files)) == expected


# ----- the BOM in the repository -------------------------------------------------------
def test_repository_bom_is_well_formed():
    """mlbom.json as committed: readable, and every model pinned to a full commit with full hashes.

    This does not need the model cache; checking the cache is what `verify` is for.
    """
    bom = intake.load_bom(ROOT / "mlbom.json")
    assert (bom["bomFormat"], bom["specVersion"]) == ("CycloneDX", "1.6")
    roles = [intake.role_of(component) for component in bom["components"]]
    assert "planner" in roles and len(roles) == len(set(roles))
    for component in bom["components"]:
        revision = component["version"]
        assert len(revision) == 40 and set(revision) <= set("0123456789abcdef")
        assert component["purl"] == f"pkg:huggingface/{component['name']}@{revision}"
        files = intake.recorded_files(component)
        assert "config.json" in files and any(path.endswith(".safetensors") for path in files)
        for size, sha256 in files.values():
            assert size > 0 and len(sha256) == 64 and set(sha256) <= set("0123456789abcdef")
