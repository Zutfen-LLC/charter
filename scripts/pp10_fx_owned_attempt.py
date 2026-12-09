#!/usr/bin/env python3
"""Controller-only custody wrapper for a future separately authorized FX drill.

The existing drill provisions and label-cleans Docker resources. This wrapper
reserves exclusive paths, records exact ownership, preserves evidence, and
removes only this invocation's remaining resources and private paths. Nothing
here runs as part of a Go test or grants the test container Docker access.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import time

ROWS = {"Q-FX-RECOVERY-READY", "Q-FX-ORDINARY-COMPAT"}
IMAGE = "sha256:700238531223c52ae1d664d7568dd343614e8cc9752a11520123519c636f85a8"
RUN = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9]+-[0-9a-f]{16}$")
NAMESPACE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
PREFIXES = ("attempt-", "private-", "acstore-", "source-")


def command(argv):
    return subprocess.run(argv, check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def path_parents(path):
    if not path.is_absolute() or str(path) != os.path.normpath(str(path)) or "," in str(path):
        raise ValueError("absolute normalized path without comma required")
    cur = Path("/")
    for part in path.parts[1:-1]:
        cur /= part
        st = cur.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.getuid()):
            raise ValueError("foreign-owned or non-directory ancestor")
        # An untrusted writer must not replace an ancestor while the attempt runs.
        if st.st_mode & 0o022 and not (st.st_uid == 0 and st.st_mode & stat.S_ISVTX):
            raise ValueError("writable ancestor refused")


def identity(path):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError("owned private directory required")
    return (st.st_dev, st.st_ino, st.st_uid, stat.S_IMODE(st.st_mode))


def mountpoints():
    result = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        value = line.split()[4]
        for a, b in ((r"\040", " "), (r"\011", "\t"), (r"\012", "\n"), (r"\134", "\\")):
            value = value.replace(a, b)
        result.append(Path(value))
    return result


def no_mounts_below(path):
    for m in mountpoints():
        if m == path or path in m.parents:
            raise ValueError("attempt path contains a mount point")


def record(path, value):
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(value, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())


def names(kind):
    if kind == "container":
        argv = ["docker", "container", "ls", "-a", "--format", "{{.Names}}"]
    else:
        argv = ["docker", kind, "ls", "--format", "{{.Name}}"]
    return set(command(argv).splitlines())


def inspect(kind, name):
    value = json.loads(command(["docker", kind, "inspect", name]))[0]
    if kind == "container":
        return value["Id"], (value.get("Config", {}).get("Labels") or {}).get("pp10-run")
    if kind == "network":
        return value["Id"], (value.get("Labels") or {}).get("pp10-run")
    # Docker volumes have immutable names, but no separate daemon ID.
    return value["Name"], (value.get("Labels") or {}).get("pp10-run")


def run_id(work):
    suffixes = set()
    for item in work.iterdir():
        found = False
        for prefix in PREFIXES:
            if item.name.startswith(prefix):
                suffix = item.name[len(prefix):]
                if not RUN.fullmatch(suffix):
                    raise ValueError("malformed attempt child")
                suffixes.add(suffix)
                found = True
                break
        if not found:
            raise ValueError("unexpected attempt child")
    if len(suffixes) > 1:
        raise ValueError("ambiguous attempt ownership")
    return next(iter(suffixes), None)


def expected_resources(namespace, rid):
    return [("container", namespace + suffix) for suffix in ("-go", "-ac", "-pgA", "-pgB")] + [
        ("network", namespace + "-net"),
        ("volume", "pp10-" + rid + "-pga"),
        ("volume", "pp10-" + rid + "-pgb"),
    ]


def inventory(namespace, rid, acquired, ledger):
    listings = {kind: names(kind) for kind in ("container", "network", "volume")}
    for kind, name in expected_resources(namespace, rid):
        if name not in listings[kind]:
            continue
        try:
            oid, label = inspect(kind, name)
        except subprocess.CalledProcessError:
            # The driver may have removed the resource after the list call.
            if name not in names(kind):
                continue
            raise
        if label != rid or ((kind, name) in acquired and acquired[(kind, name)] != oid):
            raise ValueError("same-name foreign or changed Docker resource")
        if (kind, name) not in acquired:
            acquired[(kind, name)] = oid
            record(ledger, {"event": "resource-acquired", "kind": kind, "name": name, "id": oid, "pp10-run": label})
    return listings


def capture_paths(work, work_id, rid, path_ids, ledger):
    if identity(work) != work_id:
        raise ValueError("reserved work directory identity changed")
    for prefix in PREFIXES:
        child = work / (prefix + rid)
        if not child.exists() and not child.is_symlink():
            continue
        st = child.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_dev != work_id[0]:
            raise ValueError("unsafe or foreign attempt child")
        observed = (st.st_dev, st.st_ino, st.st_uid)
        if prefix in path_ids and path_ids[prefix] != observed:
            raise ValueError("attempt child identity changed")
        if prefix not in path_ids:
            path_ids[prefix] = observed
            record(ledger, {"event": "path-acquired", "path": str(child), "device": st.st_dev, "inode": st.st_ino, "uid": st.st_uid})


def bind_marker(work, rid, row, namespace, head, ledger):
    directory = work / ("attempt-" + rid) / "markers"
    if not directory.is_dir() or directory.is_symlink():
        return False
    marker = directory / "fx-owned-attempt.json"
    payload = {"version": "pp10-fx-owned-attempt-v1", "run_id": rid, "namespace": namespace, "row": row, "head": head}
    encoded = (json.dumps(payload, sort_keys=True) + "\n").encode()
    if marker.exists() or marker.is_symlink():
        if marker.is_symlink() or marker.read_bytes() != encoded:
            raise ValueError("foreign or inconsistent ownership marker")
        return True
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(encoded)
        f.flush()
        os.fsync(f.fileno())
    record(ledger, {"event": "row-custody-marker", **payload})
    return True


def retain_out(work, rid, evidence, receipt):
    source = work / ("attempt-" + rid) / "out"
    if not source.exists():
        receipt["missing"].append("attempt/out")
        return
    if source.is_symlink() or not source.is_dir():
        raise ValueError("invalid evidence source")
    target = evidence / "controller-artifacts"
    target.mkdir(mode=0o700)
    for directory, dirs, files in os.walk(source, followlinks=False):
        base = Path(directory)
        for d in dirs:
            p = base / d
            if p.is_symlink():
                raise ValueError("symlink in evidence source")
            (target / p.relative_to(source)).mkdir(mode=0o700)
        for name in files:
            src = base / name
            st = src.lstat()
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("non-regular evidence source")
            dst = target / src.relative_to(source)
            h = hashlib.sha256()
            with src.open("rb") as inp, dst.open("xb") as out:
                os.chmod(dst, 0o600)
                for chunk in iter(lambda: inp.read(1024 * 1024), b""):
                    h.update(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            copied = hashlib.sha256(dst.read_bytes()).hexdigest()
            if copied != h.hexdigest() or hashlib.sha256(src.read_bytes()).hexdigest() != copied:
                raise ValueError("evidence copy hash mismatch")
            receipt["artifacts"][str(src.relative_to(source))] = copied
    for required in ("source-manifest.json", "drill-test.log", "drill-results.json", "cleanup-readback.txt"):
        if required not in receipt["artifacts"]:
            receipt["missing"].append(required)


def remove_resources(namespace, rid, acquired, ledger):
    inventory(namespace, rid, acquired, ledger)
    for kind, name in expected_resources(namespace, rid):
        if name not in names(kind):
            continue
        oid, label = inspect(kind, name)
        if label != rid or acquired.get((kind, name)) != oid:
            raise ValueError("resource ownership changed before cleanup")
        args = ["docker", kind, "rm"]
        if kind == "container":
            args.append("-f")
        command(args + [oid])
        record(ledger, {"event": "resource-removed", "kind": kind, "name": name, "id": oid, "pp10-run": rid})
    final = {kind: names(kind) for kind in ("container", "network", "volume")}
    for kind, name in expected_resources(namespace, rid):
        if name in final[kind]:
            raise ValueError("Docker resource remains after teardown")
        record(ledger, {"event": "resource-absent", "kind": kind, "name": name})


def remove_paths(work, expected_identity, rid, path_ids, ledger):
    path_parents(work)
    if identity(work) != expected_identity:
        raise ValueError("work directory identity changed")
    no_mounts_below(work)
    for prefix in PREFIXES:
        child = work / (prefix + rid)
        if not child.exists() and not child.is_symlink():
            record(ledger, {"event": "path-never-created-or-absent", "path": str(child)})
            continue
        st = child.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_dev != expected_identity[0] or path_ids.get(prefix) != (st.st_dev, st.st_ino, st.st_uid):
            raise ValueError("unsafe, foreign, or uncaptured attempt child")
        no_mounts_below(child)
        record(ledger, {"event": "path-acquired", "path": str(child), "device": st.st_dev, "inode": st.st_ino})
        # Only this already-bound immediate child is mounted; no Docker socket.
        # rm does not follow symlinks and --one-file-system refuses traversal
        # of a nested filesystem. Failure leaves the workspace for inspection.
        command(["docker", "run", "--rm", "--network", "none", "--label", "pp10-cleanup-run=" + rid,
                 "--mount", "type=bind,source=" + str(child) + ",target=/target,bind-propagation=rprivate",
                 "--entrypoint", "/bin/sh", IMAGE, "-ec",
                 "find /target -xdev -mindepth 1 -maxdepth 1 -exec rm -rf --one-file-system -- {} +"])
        after = child.lstat()
        if (after.st_dev, after.st_ino) != (st.st_dev, st.st_ino):
            raise ValueError("attempt child identity changed during cleanup")
        child.rmdir()
        if child.exists() or child.is_symlink():
            raise ValueError("attempt child still exists")
        record(ledger, {"event": "path-absent", "path": str(child)})
    if list(work.iterdir()):
        raise ValueError("unexpected work entries remain")
    if identity(work) != expected_identity:
        raise ValueError("work directory identity changed before removal")
    work.rmdir()
    if work.exists() or work.is_symlink():
        raise ValueError("work directory still exists")
    record(ledger, {"event": "work-absent", "path": str(work)})


def main():
    p = argparse.ArgumentParser(description=__doc__)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--row", choices=sorted(ROWS))
    group.add_argument("--all", action="store_true", help="run the driver's complete default population only when separately authorized")
    p.add_argument("--head", required=True)
    p.add_argument("--namespace", required=True)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument("--evidence", type=Path, required=True)
    a = p.parse_args()
    if a.all:
        a.row = "*"
    if not re.fullmatch(r"[0-9a-f]{40}", a.head) or not NAMESPACE.fullmatch(a.namespace):
        p.error("exact head and valid dedicated namespace required")
    path_parents(a.work)
    path_parents(a.evidence)
    if a.work == a.evidence or a.work in a.evidence.parents or a.evidence in a.work.parents:
        p.error("work and evidence must be separate")
    repo = Path(__file__).resolve().parent.parent
    if command(["git", "-C", str(repo), "rev-parse", "HEAD"]).strip() != a.head or command(["git", "-C", str(repo), "status", "--porcelain=v1"]).strip():
        raise ValueError("clean exact-head worktree required")
    if command(["docker", "image", "inspect", IMAGE, "--format", "{{.Id}}"]).strip() != IMAGE:
        raise ValueError("pinned cleanup image unavailable")
    for kind, suffixes in (("container", ("-go", "-ac", "-pgA", "-pgB")), ("network", ("-net",))):
        existing = names(kind)
        if any(a.namespace + suffix in existing for suffix in suffixes):
            raise ValueError("namespace collision")
    a.work.mkdir(mode=0o700)
    try:
        a.evidence.mkdir(mode=0o700)
    except BaseException:
        a.work.rmdir()
        raise
    work_id = identity(a.work)
    evidence_id = identity(a.evidence)
    ledger = a.evidence / "ownership.jsonl"
    receipt = {"head": a.head, "row": a.row, "namespace": a.namespace, "work": str(a.work), "work_identity": work_id,
               "evidence": str(a.evidence), "evidence_identity": evidence_id, "run_id": None, "artifacts": {}, "missing": [], "primary_exit": None, "cleanup": "unknown", "errors": []}
    record(ledger, {"event": "exclusive-reservation", "work": str(a.work), "work_identity": work_id, "evidence": str(a.evidence), "evidence_identity": evidence_id, "namespace": a.namespace})
    acquired = {}
    path_ids = {}
    process = None
    interrupted = []
    def forward(sig, _frame):
        interrupted.append(sig)
        if process is not None and process.poll() is None:
            os.killpg(process.pid, sig)
    old = {s: signal.signal(s, forward) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}
    try:
        env = os.environ.copy()
        env.update(PP10_EXPECT_HEAD=a.head, PP10_DRILL_NAMESPACE=a.namespace, PP10_DRILL_WORK=str(a.work), PP10_DRILL_EVIDENCE=str(a.evidence))
        with (a.evidence / "controller.log").open("xb") as log:
            os.chmod(a.evidence / "controller.log", 0o600)
            driver_args = [] if a.all else [a.row]
            process = subprocess.Popen([str(repo / "scripts/pp10_drill.sh"), *driver_args], cwd=repo, env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            record(ledger, {"event": "driver-start", "pid": process.pid, "process_group": process.pid})
            while process.poll() is None:
                rid = run_id(a.work)
                if rid:
                    receipt["run_id"] = rid
                    capture_paths(a.work, work_id, rid, path_ids, ledger)
                    bind_marker(a.work, rid, a.row, a.namespace, a.head, ledger)
                    inventory(a.namespace, rid, acquired, ledger)
                time.sleep(0.5)
            receipt["primary_exit"] = process.wait()
            log.flush()
            os.fsync(log.fileno())
    except BaseException as exc:
        receipt["errors"].append("launch/inventory: " + type(exc).__name__ + ": " + str(exc))
        if process is not None and process.poll() is None:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
        if process is not None:
            receipt["primary_exit"] = process.returncode
    finally:
        for s, handler in old.items():
            signal.signal(s, handler)
        try:
            if identity(a.work) != work_id or identity(a.evidence) != evidence_id:
                raise ValueError("reserved directory identity changed")
            rid = run_id(a.work)
            if receipt["run_id"] and rid and receipt["run_id"] != rid:
                raise ValueError("run identity changed")
            rid = rid or receipt["run_id"]
            receipt["run_id"] = rid
            if rid:
                capture_paths(a.work, work_id, rid, path_ids, ledger)
                remove_resources(a.namespace, rid, acquired, ledger)
                retain_out(a.work, rid, a.evidence, receipt)
                if receipt["primary_exit"] == 0:
                    for kind, name in expected_resources(a.namespace, rid):
                        if (kind, name) not in acquired:
                            receipt["missing"].append("acquired identity: " + kind + "/" + name)
                remove_paths(a.work, work_id, rid, path_ids, ledger)
            else:
                # No run ID is safe only when the work directory and all
                # namespace inventories remain empty.
                if list(a.work.iterdir()) or any(a.namespace + s in names("container") for s in ("-go", "-ac", "-pgA", "-pgB")) or a.namespace + "-net" in names("network"):
                    raise ValueError("partial setup has no unambiguous owner")
                a.work.rmdir()
            receipt["cleanup"] = "verified-absent"
        except BaseException as exc:
            receipt["cleanup"] = "failed-or-unverified"
            receipt["errors"].append("cleanup: " + type(exc).__name__ + ": " + str(exc))
        receipt["interrupted_signals"] = interrupted
        record(a.evidence / "cleanup-receipt.jsonl", receipt)
    if receipt["primary_exit"] != 0 or receipt["cleanup"] != "verified-absent" or receipt["missing"] or receipt["errors"] or interrupted:
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("FX custody refused:", type(exc).__name__, str(exc), file=sys.stderr)
        sys.exit(2)
