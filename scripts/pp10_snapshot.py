#!/usr/bin/env python3
"""Private, exclusive PP10 attempts bound to exact immutable Git objects."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys


def exclusive_file(path, content):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def owned_base(path):
    base = Path(os.path.abspath(path))
    # Resolve and inspect parents before creating anything; a symlink must not
    # redirect a private source/credential namespace to a different location.
    current = Path(base.anchor)
    for part in base.parts[1:]:
        current = current / part
        if current.is_symlink():
            raise ValueError("symlinked attempt parent refused")
        if current.exists() and not current.is_dir():
            raise ValueError("non-directory attempt parent refused")
        if current.exists() and current.stat().st_uid not in {0, os.getuid()}:
            raise ValueError("foreign-owned attempt ancestor refused")
    if not base.exists():
        base.mkdir(mode=0o700)
    info = base.stat()
    if info.st_uid != os.getuid():
        raise ValueError("foreign-owned attempt parent refused")
    # Narrow an existing task-owned directory, never relax private custody.
    base.chmod(0o700)
    return base


def tree_entries(repo, head):
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        raise ValueError("exact lowercase source SHA required")
    raw = subprocess.check_output(["git", "-C", str(repo), "ls-tree", "-rz", "--full-tree", head])
    result = {}
    for record in raw.split(b"\0"):
        if not record:
            continue
        metadata, encoded_path = record.split(b"\t", 1)
        mode, kind, oid = metadata.decode("ascii").split()
        name = encoded_path.decode("utf-8")
        path = PurePosixPath(name)
        if kind != "blob" or mode not in {"100644", "100755"}:
            raise ValueError("non-regular source entry refused")
        if path.is_absolute() or ".." in path.parts or str(path) != name:
            raise ValueError("unsafe source entry refused")
        result[name] = {"git_blob": oid, "mode": mode}
    if not result:
        raise ValueError("empty source tree refused")
    return result


def verify_source(source, manifest):
    source = Path(source)
    data = json.loads(Path(manifest).read_text(encoding="utf-8"))
    observed = set()
    for directory, dirs, files in os.walk(source, followlinks=False):
        for name in dirs + files:
            if (Path(directory) / name).is_symlink():
                raise ValueError("source symlink refused")
        for name in files:
            path = Path(directory) / name
            if not path.is_file():
                raise ValueError("non-regular source file refused")
            relative = path.relative_to(source).as_posix()
            observed.add(relative)
            expected = data["files"].get(relative)
            if expected is None:
                raise ValueError("untracked source file refused")
            payload = path.read_bytes()
            git_blob = hashlib.sha1(b"blob " + str(len(payload)).encode("ascii") + b"\0" + payload).hexdigest()
            mode = "100755" if path.stat().st_mode & 0o111 else "100644"
            if git_blob != expected["git_blob"] or mode != expected["mode"]:
                raise ValueError("source blob or mode mismatch")
    if observed != set(data["files"]):
        raise ValueError("source file population mismatch")
    return data


def prepare(repo, head, base, run_id, password):
    if not re.fullmatch(r"[A-Za-z0-9-]{1,100}", run_id):
        raise ValueError("invalid invocation identity")
    if any(character in password for character in "\r\n\0"):
        raise ValueError("password cannot be represented in a private environment file")
    entries = tree_entries(repo, head)
    base = owned_base(base)
    work = base / ("attempt-" + run_id)
    work.mkdir(mode=0o700)  # Exclusive: no reuse, including dangling symlinks.
    private = base / ("private-" + run_id)
    acstore = base / ("acstore-" + run_id)
    source = base / ("source-" + run_id)
    private.mkdir(mode=0o700)
    acstore.mkdir(mode=0o700)
    source.mkdir(mode=0o700)
    for name in ["markers", "public", "out", "snaps", "build-cache", "client-tls"]:
        (work / name).mkdir(mode=0o700)
    (private / "tls").mkdir(mode=0o700)
    from urllib.parse import quote
    encoded = quote(password, safe="")
    exclusive_file(private / "postgres.env", ("POSTGRES_USER=charter\nPOSTGRES_DB=charter\nPOSTGRES_PASSWORD=" + password + "\nPGUSER=charter\nPGDATABASE=charter\nPGPASSWORD=" + password + "\n").encode())
    exclusive_file(work / "test.env", ("CHARTER_TEST_DATABASE_URL=postgres://charter:" + encoded + "@pgA:5432/charter?sslmode=disable\nPP10_DRILL_COPY_URL=postgres://charter:" + encoded + "@pgB:5432/charter_copy?sslmode=disable\n").encode())
    archive = subprocess.Popen(["git", "-C", str(repo), "archive", "--format=tar", head], stdout=subprocess.PIPE)
    assert archive.stdout is not None
    try:
        extracted = subprocess.run(["tar", "--extract", "--no-same-owner", "--directory", str(source)], stdin=archive.stdout, capture_output=True)
        archive.stdout.close()
        archive_status = archive.wait(timeout=60)
    finally:
        if archive.poll() is None:
            archive.kill()
            archive.wait()
    if extracted.returncode or archive_status:
        raise ValueError("immutable source extraction failed")
    tree = subprocess.check_output(["git", "-C", str(repo), "rev-parse", head + "^{tree}"], text=True).strip()
    manifest = {"schema": "pp10-source-snapshot-v1", "producer_sha": head, "tree_oid": tree, "source_directory": str(source), "files": entries}
    exclusive_file(work / "out" / "source-manifest.json", (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode())
    verify_source(source, work / "out" / "source-manifest.json")
    return work


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("prepare")
    for name in ["repo", "head", "base", "run-id"]:
        create.add_argument("--" + name, required=True)
    verify = commands.add_parser("verify")
    verify.add_argument("--source", required=True)
    verify.add_argument("--manifest", required=True)
    args = parser.parse_args()
    try:
        if args.command == "prepare":
            work = prepare(args.repo, args.head, args.base, args.run_id, os.environ["PP10_PRIVATE_PG_PASSWORD"])
            print("exclusive source-bound attempt prepared: " + str(work))
        else:
            data = verify_source(args.source, args.manifest)
            print("source snapshot verified: " + data["producer_sha"])
    except (ValueError, OSError, subprocess.SubprocessError, KeyError) as exc:
        # Do not echo subprocess output or credential-derived values.
        print("PP10 source/attempt preparation refused: " + type(exc).__name__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
