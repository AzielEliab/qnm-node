"""Chain load checks the stored tip hash against a recomputation.

A replaced file that still recomputes is loaded. Chain does not keep a
tip or a count outside the chain file, so that replacement is not
detected here.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from qnm.boot import AUTHOR, QNMRefuse, SPEC
from qnm.chain import GENESIS_PREV, Chain, _core, _expected_hash, fork_prefix
from qnm.node import Node

ROOT = Path(__file__).resolve().parents[1]
LIMIT = "does not keep a tip or a count outside"
UTC = "2026-01-01T00:00:00Z"


def test_tampered_tip_is_refused(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    chain.append("note", {"n": 1})
    chain.append("note", {"n": 2})
    held = chain.tip
    lines = chain.path.read_text(encoding="utf-8").splitlines()
    row = json.loads(lines[-1])
    row["hash"] = "ab" * 32
    lines[-1] = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    chain.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(QNMRefuse) as exc:
        Chain(tmp_path)
    assert exc.value.code == "QNM-CHAIN-TIP"
    assert "stored tip hash does not match" in exc.value.detail
    assert chain.tip == held
    with pytest.raises(QNMRefuse):
        chain._load()
    assert chain.tip == held


def test_consistent_rewrite_loads_without_an_outside_anchor(tmp_path: Path) -> None:
    original = Chain(tmp_path / "original")
    original.append("note", {"n": 1})
    original.append("note", {"n": 2})
    replacement = Chain(tmp_path / "replacement")
    replacement.append("other", {"n": 9})
    assert replacement.verify()["ok"] is True
    assert replacement.tip != original.tip
    original.path.write_bytes(replacement.path.read_bytes())
    loaded = Chain(tmp_path / "original")
    assert loaded.verify()["ok"] is True
    assert loaded.tip == replacement.tip
    assert len(loaded) == 1
    source = (ROOT / "qnm" / "chain.py").read_text(encoding="utf-8")
    no_rewrite = (ROOT / "docs" / "NO-REWRITE-1.0.md").read_text(encoding="utf-8")
    build = (ROOT / "docs" / "QNM-BUILD-1.0.md").read_text(encoding="utf-8")
    assert LIMIT in source
    assert LIMIT in no_rewrite
    assert LIMIT in build
    assert "Truncation (tail deletion)" in source
    assert "Truncation (tail deletion)" in no_rewrite
    assert "Truncation (tail deletion)" in build


def _lines(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    parts = text.split("\n")
    if parts and parts[-1] == "":
        parts.pop()
    return parts


def _write(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def _record(seq: object, prev: str, body: object, *, hash_seq: object | None = None, hash_body: object | None = None) -> str:
    use_seq = seq if hash_seq is None else hash_seq
    use_body = body if hash_body is None else hash_body
    digest = _expected_hash(
        _core(
            author=AUTHOR,
            body=use_body,  # type: ignore[arg-type]
            kind="note",
            prev=str(prev),
            seq=use_seq,  # type: ignore[arg-type]
            spec=SPEC,
            utc=UTC,
        )
    )
    row = {
        "author": AUTHOR,
        "body": body,
        "hash": digest,
        "kind": "note",
        "prev": prev,
        "seq": seq,
        "spec": SPEC,
        "utc": UTC,
    }
    return json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _refuse(path: Path) -> QNMRefuse:
    with pytest.raises(QNMRefuse) as exc:
        Chain(path.parent.parent.parent)
    assert exc.value.code == "QNM-CHAIN-TIP"
    return exc.value


def test_middle_edit_with_only_its_hash_fixed_is_refused(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    chain.append("note", {"n": 1})
    chain.append("note", {"n": 2})
    chain.append("note", {"n": 3})
    held = chain.tip
    lines = _lines(chain.path)
    row = json.loads(lines[1])
    row["body"] = {"n": 99}
    row["hash"] = _expected_hash(
        _core(
            author=row["author"],
            body=row["body"],
            kind=row["kind"],
            prev=row["prev"],
            seq=row["seq"],
            spec=row["spec"],
            utc=row["utc"],
        )
    )
    lines[1] = json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    _write(chain.path, lines)
    exc = _refuse(chain.path)
    assert "previous record" in exc.detail
    assert chain.tip == held
    with pytest.raises(QNMRefuse) as again:
        chain._load()
    assert again.value.code == "QNM-CHAIN-TIP"
    assert chain.tip == held
    with pytest.raises(QNMRefuse) as started:
        Node(tmp_path)
    assert started.value.code == "QNM-CHAIN-TIP"


def test_swapped_and_duplicated_lines_are_refused(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    chain.append("note", {"n": 1})
    chain.append("note", {"n": 2})
    chain.append("note", {"n": 3})
    lines = _lines(chain.path)
    swapped = [lines[1], lines[0], lines[2]]
    _write(chain.path, swapped)
    assert "genesis" in _refuse(chain.path).detail or "position" in _refuse(chain.path).detail
    _write(chain.path, [lines[0], lines[0], lines[1]])
    exc = _refuse(chain.path)
    assert exc.code == "QNM-CHAIN-TIP"


def test_bad_genesis_and_appended_prev_or_seq_are_refused(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    chain.append("note", {"n": 1})
    first = json.loads(_lines(chain.path)[0])
    first["prev"] = "1" * 64
    first["hash"] = _expected_hash(
        _core(
            author=first["author"],
            body=first["body"],
            kind=first["kind"],
            prev=first["prev"],
            seq=first["seq"],
            spec=first["spec"],
            utc=first["utc"],
        )
    )
    _write(chain.path, [json.dumps(first, sort_keys=True, separators=(",", ":"), ensure_ascii=False)])
    assert "genesis" in _refuse(chain.path).detail

    chain = Chain(tmp_path / "append")
    chain.append("note", {"n": 1})
    tip = chain.tip
    good = _lines(chain.path)
    _write(chain.path, good + [_record(2, "f" * 64, {"n": 2})])
    assert "previous record" in _refuse(chain.path).detail
    _write(chain.path, good + [_record(9, tip, {"n": 2})])
    assert "position" in _refuse(chain.path).detail


def test_seq_must_be_an_int(tmp_path: Path) -> None:
    cases = (
        (True, True, "chain seq is not an int"),
        (1.0, 1.0, "chain seq is not an int"),
        ("1", "1", "chain seq is not an int"),
    )
    for seq, hash_seq, detail in cases:
        path = tmp_path / "seq" / str(type(seq).__name__)
        path.mkdir(parents=True)
        target = path / "data" / "chain" / "node.jsonl"
        target.parent.mkdir(parents=True)
        target.write_text(_record(seq, GENESIS_PREV, {"n": 1}, hash_seq=hash_seq) + "\n", encoding="utf-8")
        exc = _refuse(target)
        assert exc.detail == detail
    one = _record(1.0, GENESIS_PREV, {"n": 1}, hash_seq=1.0).replace('"seq":1.0', '"seq":1e0', 1)
    target = tmp_path / "exp1" / "data" / "chain" / "node.jsonl"
    target.parent.mkdir(parents=True)
    target.write_text(one + "\n", encoding="utf-8")
    assert _refuse(target).detail == "chain seq is not an int"
    first = _record(1, GENESIS_PREV, {"n": 1})
    tip = json.loads(first)["hash"]
    second = _record(2.0, tip, {"n": 2}, hash_seq=2.0).replace('"seq":2.0', '"seq":2e0', 1)
    target = tmp_path / "exp2" / "data" / "chain" / "node.jsonl"
    target.parent.mkdir(parents=True)
    target.write_text(first + "\n" + second + "\n", encoding="utf-8")
    assert "2e0" in second
    assert _refuse(target).detail == "chain seq is not an int"


def test_malformed_chain_file_is_coded(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    chain.append("note", {"n": 1})
    good = chain.path.read_bytes()
    chain.path.write_bytes(good + b'{"seq":')
    assert _refuse(chain.path).detail == "truncated sequence record"
    chain.path.write_bytes(b"\xef\xbb\xbf" + good)
    assert "byte order mark" in _refuse(chain.path).detail
    chain.path.write_bytes(b"\xff\xfe\n")
    assert _refuse(chain.path).detail == "chain file is not utf-8"
    chain.path.write_text("[1, 2, 3]\n", encoding="utf-8")
    assert _refuse(chain.path).detail == "chain record is not an object"
    chain.path.write_text(_record(1, GENESIS_PREV, [["k", "v"]], hash_body={"k": "v"}) + "\n", encoding="utf-8")
    assert _refuse(chain.path).detail == "chain body is not an object"
    missing = json.loads(_record(1, GENESIS_PREV, {"n": 1}))
    del missing["utc"]
    chain.path.write_text(json.dumps(missing, sort_keys=True, separators=(",", ":")) + "\n", encoding="utf-8")
    assert _refuse(chain.path).detail == "chain record is missing a field"


def test_line_separator_in_body_roundtrips(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    text = "kept\u2028together"
    chain.append("note", {"text": text})
    loaded = Chain(tmp_path)
    assert loaded.verify()["ok"] is True
    assert loaded._links[-1].body["text"] == text


REPAIR = "returns the leading records whose prev links and hashes still recompute"
WRITER = "another chain writer advanced this root; append refused"
NESTED = "chain record is too deeply nested"
HUGE = "chain record integer exceeds the conversion limit"
NEST_DEPTH = 12000


def test_tail_deletion_of_a_complete_record_still_loads(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    chain.append("note", {"n": 1})
    chain.append("note", {"n": 2})
    first = _lines(chain.path)[0]
    _write(chain.path, [first])
    loaded = Chain(tmp_path)
    assert len(loaded) == 1
    assert loaded.verify()["ok"] is True


def _repair_text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_second_chain_on_one_root_does_not_fork(tmp_path: Path) -> None:
    first = Chain(tmp_path)
    second = Chain(tmp_path)
    link = first.append("note", {"n": 1})
    held = first.path.read_bytes()
    with pytest.raises(QNMRefuse) as exc:
        second.append("note", {"n": 2})
    assert exc.value.code == "QNM-CHAIN-WRITER"
    assert exc.value.detail == WRITER
    assert first.path.read_bytes() == held
    assert len(second) == 0
    loaded = Chain(tmp_path)
    assert len(loaded) == 1
    assert loaded.tip == link.hash
    assert loaded.verify()["ok"] is True
    fresh = Chain(tmp_path)
    fresh.append("note", {"n": 2})
    loaded = Chain(tmp_path)
    assert len(loaded) == 2
    assert loaded.verify()["ok"] is True
    assert loaded._links[0].hash == link.hash
    source = _repair_text("qnm/chain.py")
    no_rewrite = _repair_text("docs/NO-REWRITE-1.0.md")
    build = _repair_text("docs/QNM-BUILD-1.0.md")
    for text in (source, no_rewrite, build):
        assert "QNM-CHAIN-WRITER" in text
        assert REPAIR in text
        assert "Repair does not modify that file." in text


def test_parallel_instances_fail_closed(tmp_path: Path) -> None:
    barrier = threading.Barrier(2)
    results: dict[int, tuple[str, str]] = {}

    def work(name: int) -> None:
        chain = Chain(tmp_path)
        barrier.wait()
        try:
            link = chain.append("note", {"n": name})
        except QNMRefuse as exc:
            results[name] = ("refuse", exc.code)
            return
        results[name] = ("ok", link.hash)

    threads = [threading.Thread(target=work, args=(name,)) for name in (1, 2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(item[0] for item in results.values()) == ["ok", "refuse"]
    assert results[1][1] == "QNM-CHAIN-WRITER" or results[2][1] == "QNM-CHAIN-WRITER"
    loaded = Chain(tmp_path)
    assert len(loaded) == 1
    assert loaded.verify()["ok"] is True


def test_threads_on_one_chain_serialize(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    barrier = threading.Barrier(8)
    errors: list[BaseException] = []

    def work(name: int) -> None:
        barrier.wait()
        try:
            chain.append("note", {"n": name})
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=work, args=(name,)) for name in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    loaded = Chain(tmp_path)
    assert len(loaded) == 8
    assert loaded.verify()["ok"] is True
    seqs = [link.seq for link in loaded]
    assert seqs == list(range(1, 9))


def test_two_processes_do_not_fork(tmp_path: Path) -> None:
    worker = tmp_path / "worker.py"
    worker.write_text(
        "\n".join(
            [
                "import json, sys, time",
                "from pathlib import Path",
                "from qnm.boot import QNMRefuse",
                "from qnm.chain import Chain",
                "root = Path(sys.argv[1])",
                "ready = Path(sys.argv[2])",
                "go = Path(sys.argv[3])",
                "chain = Chain(root)",
                "ready.write_text('ready', encoding='utf-8')",
                "while not go.is_file():",
                "    time.sleep(0.01)",
                "try:",
                "    link = chain.append('note', {'n': int(sys.argv[4])})",
                "    print(json.dumps({'ok': True, 'hash': link.hash}))",
                "except QNMRefuse as exc:",
                "    print(json.dumps({'ok': False, 'code': exc.code, 'detail': exc.detail}))",
                "",
            ]
        ),
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    procs = []
    for name in (1, 2):
        procs.append(
            subprocess.Popen(
                [
                    sys.executable,
                    str(worker),
                    str(tmp_path),
                    str(tmp_path / f"ready-{name}"),
                    str(tmp_path / "go"),
                    str(name),
                ],
                cwd=str(ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
        )
    deadline = time.monotonic() + 20
    try:
        while time.monotonic() < deadline:
            if all((tmp_path / f"ready-{name}").is_file() for name in (1, 2)):
                break
            if any(proc.poll() is not None for proc in procs):
                break
            time.sleep(0.01)
        else:
            raise AssertionError("workers did not construct Chain")
        (tmp_path / "go").write_text("go", encoding="utf-8")
        outs = []
        for proc in procs:
            out, err = proc.communicate(timeout=20)
            assert proc.returncode == 0, err
            outs.append(json.loads(out.strip()))
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=5)
    oks = [item for item in outs if item["ok"] is True]
    refused = [item for item in outs if item["ok"] is False]
    assert len(oks) == 1
    assert len(refused) == 1
    assert refused[0]["code"] == "QNM-CHAIN-WRITER"
    assert refused[0]["detail"] == WRITER
    loaded = Chain(tmp_path)
    assert len(loaded) == 1
    assert loaded.tip == oks[0]["hash"]
    assert loaded.verify()["ok"] is True


def test_legacy_fork_refuses_and_prefix_repairs(tmp_path: Path) -> None:
    head = Chain(tmp_path / "head")
    head.append("note", {"n": 1})
    head.append("note", {"n": 2})
    other = Chain(tmp_path / "other")
    other.append("note", {"kept": False})
    other.append("note", {"n": 9})
    head_lines = _lines(head.path)
    other_lines = _lines(other.path)
    forked_lines = [head_lines[0], head_lines[1], other_lines[1]]
    forked = tmp_path / "forked"
    path = forked / "data" / "chain" / "node.jsonl"
    path.parent.mkdir(parents=True)
    _write(path, forked_lines)
    raw = path.read_bytes()
    with pytest.raises(QNMRefuse) as exc:
        Chain(forked)
    assert exc.value.code == "QNM-CHAIN-TIP"
    prefix = fork_prefix(raw)
    assert path.read_bytes() == raw
    assert prefix == (head_lines[0] + "\n" + head_lines[1] + "\n").encode("utf-8")
    repaired = tmp_path / "repaired"
    repaired_path = repaired / "data" / "chain" / "node.jsonl"
    repaired_path.parent.mkdir(parents=True)
    repaired_path.write_bytes(prefix)
    loaded = Chain(repaired)
    assert len(loaded) == 2
    assert loaded.verify()["ok"] is True
    assert loaded.tip == head.tip
    assert fork_prefix(raw + b'{"seq":') == prefix


def test_deep_nesting_and_huge_integer_are_coded(tmp_path: Path) -> None:
    chain = Chain(tmp_path)
    chain.append("note", {"n": 1})
    held = chain.tip
    good = chain.path.read_bytes()
    body = '{"k":' * NEST_DEPTH + "1" + "}" * NEST_DEPTH
    nested = (
        '{"author":"Aziel Eliab","body":'
        + body
        + ',"hash":"'
        + ("ab" * 32)
        + '","kind":"note","prev":"'
        + GENESIS_PREV
        + '","seq":1,"spec":"QNM-BUILD-1.0","utc":"2026-01-01T00:00:00Z"}\n'
    )
    chain.path.write_text(nested, encoding="utf-8")
    with pytest.raises(QNMRefuse) as exc:
        Chain(tmp_path)
    assert exc.value.code == "QNM-CHAIN-TIP"
    assert exc.value.detail == NESTED
    assert isinstance(exc.value.__cause__, RecursionError)
    with pytest.raises(QNMRefuse) as again:
        chain._load()
    assert again.value.code == "QNM-CHAIN-TIP"
    assert again.value.detail == NESTED
    assert chain.tip == held

    digits = sys.get_int_max_str_digits()
    width = 5000 if digits <= 0 else digits + 50
    huge = '{"seq":' + ("9" * width) + ',"kind":"note"}\n'
    chain.path.write_text(huge, encoding="utf-8")
    with pytest.raises(QNMRefuse) as exc:
        Chain(tmp_path)
    assert exc.value.code == "QNM-CHAIN-TIP"
    assert exc.value.detail == HUGE
    assert isinstance(exc.value.__cause__, ValueError)
    assert not isinstance(exc.value.__cause__, json.JSONDecodeError)
    with pytest.raises(QNMRefuse) as again:
        chain._load()
    assert again.value.detail == HUGE
    assert chain.tip == held
    chain.path.write_bytes(good)

    deep: dict[str, object] = {"a": 1}
    for _ in range(NEST_DEPTH):
        deep = {"a": deep}
    before = chain.path.read_bytes()
    with pytest.raises(QNMRefuse) as exc:
        chain.append("note", deep)
    assert exc.value.code == "QNM-CHAIN-TIP"
    assert exc.value.detail == NESTED
    assert isinstance(exc.value.__cause__, RecursionError)
    assert chain.path.read_bytes() == before
    assert chain.tip == held

    old_limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(0)
    try:
        number = int("9" * width)
    finally:
        sys.set_int_max_str_digits(old_limit)
    with pytest.raises(QNMRefuse) as exc:
        chain.append("note", {"n": number})
    assert exc.value.code == "QNM-CHAIN-TIP"
    assert exc.value.detail == HUGE
    assert isinstance(exc.value.__cause__, ValueError)
    assert chain.path.read_bytes() == before
    assert len(chain) == 1
    assert chain.tip == held
    loaded = Chain(tmp_path)
    assert loaded.verify()["ok"] is True
    assert loaded.tip == held
