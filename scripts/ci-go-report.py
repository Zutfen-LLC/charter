#!/usr/bin/env python3
"""Summarize the ordinary Go JSON stream and enforce the checked-in DB census."""
import argparse
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import re


MODULE = "github.com/Zutfen-LLC/charter"
PACKAGE = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
BUILD_ID = re.compile(rf"{PACKAGE.pattern}(?: \[{PACKAGE.pattern}\.test\])?")
LOCATION = re.compile(r"^\s*([A-Za-z0-9_]+\.go:[0-9]+):\s*(.*)")
# These labels explain existing skips; none makes a runtime skip expected.
NO_DB = "CHARTER_TEST_DATABASE_URL not set; skipping DB test"
ROLE_REASONS = (
    "cannot change role default:",
    "cannot grant the owner role in this environment:",
)


def is_test_name(name):
    # go test emits identities verbatim: subtest names keep their punctuation
    # ("retention=locked") and duplicate sibling names gain "#01" sequence
    # suffixes, so an identity is any non-empty string of printable,
    # whitespace-free characters. Matching and lifecycle checks use the exact
    # string; summary rendering escapes names separately (code_span below).
    return (isinstance(name, str) and name != ""
            and all(not character.isspace() and character.isprintable()
                    for character in name))


def code_span(text):
    # Markdown code span that stays a code span even when an identity holds
    # backticks; the longest backtick run plus padding keeps the content inert.
    fence = "`" * (max((len(run.group(0)) for run in re.finditer(r"`+", text)),
                       default=0) + 1)
    return f"{fence} {text} {fence}"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def inventory(path):
    package = None
    required = set()
    for line in path.read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            directory = line[1:-1]
            require(PACKAGE.fullmatch(directory), "invalid coverage inventory package")
            package = f"{MODULE}/{directory}"
        else:
            require(package is not None and is_test_name(line)
                    and (package, line) not in required, "invalid or duplicate coverage inventory row")
            required.add((package, line))
    require(required, "empty coverage inventory")
    return required


def read_events(path, selected, results, diagnostics, packages, build_failures):
    active = defaultdict(set)
    no_tests = set()
    for number, line in enumerate(path.open(encoding="utf-8"), 1):
        error = f"invalid event or lifecycle at line {number}"
        require(line.endswith("\n"), error)
        try:
            event = json.loads(line)
        except ValueError:
            raise ValueError(error) from None
        require(isinstance(event, dict), error)
        action, pkg, test = (event.get(key) for key in ("Action", "Package", "Test"))
        if action in ("build-output", "build-fail"):
            build_id = event.get("ImportPath")
            require(isinstance(build_id, str) and BUILD_ID.fullmatch(build_id)
                    and build_id not in build_failures, error)
            if action == "build-output":
                require(isinstance(event.get("Output"), str), error)
            else:
                build_failures.add(build_id)
            continue
        require(isinstance(pkg, str) and pkg in selected, error)
        require("Test" not in event or is_test_name(test), error)
        if action == "start":
            require(test is None and pkg not in packages, error)
            packages[pkg] = "started"
            continue
        require(packages.get(pkg) == "started", error)
        key = (pkg, test)
        if action == "output":
            output = event.get("Output")
            require(isinstance(output, str), error)
            if test is None and output.split() == ["?", pkg, "[no", "test", "files]"]:
                require(pkg not in active and pkg not in no_tests, error)
                no_tests.add(pkg)
            for row in output.splitlines():
                if match := LOCATION.match(row):
                    location, message = match.groups()
                    label = NO_DB if message == NO_DB else next(
                        (reason.rstrip(":") for reason in ROLE_REASONS if message.startswith(reason)),
                        None,
                    )
                    diagnostics[key].add((location, label))
        elif action == "run":
            if test is None:
                raise ValueError(error)
            require(pkg not in no_tests and key not in results and test not in active[pkg], error)
            root, separator, _ = test.partition("/")
            require(not separator or root in active[pkg], error)
            active[pkg].add(test)
        elif action in ("pause", "cont"):
            require(test in active[pkg], error)
        elif action in ("pass", "skip", "fail"):
            if test is not None:
                require(test in active[pkg]
                        and not any(child.startswith(f"{test}/") for child in active[pkg]), error)
                active[pkg].remove(test)
                results[key] = action
            else:
                require(not active[pkg] and (action == "skip") == (pkg in no_tests), error)
                packages[pkg] = action
        else:
            raise ValueError(error)
    require(packages.keys() == selected and "started" not in packages.values(),
            "missing package start or terminal result")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path)
    parser.add_argument("go_status", type=int)
    parser.add_argument("packages", type=Path)
    parser.add_argument("--required", type=Path,
                        default=Path(__file__).with_name("ci-postgres-required.txt"))
    args = parser.parse_args()
    results, diagnostics, packages, required = {}, defaultdict(set), {}, set()
    build_failures = set()
    stream_error = None
    try:
        required = inventory(args.required)
        selection = args.packages.read_text().splitlines()
        selected = set(selection)
        require(selected and len(selected) == len(selection)
                and all(PACKAGE.fullmatch(pkg) for pkg in selected), "invalid package selection")
        read_events(args.events, selected, results, diagnostics, packages, build_failures)
    except ValueError as error:
        # Do not include raw decoder errors (including their input bytes).
        stream_error = "invalid text encoding" if isinstance(error, UnicodeError) else str(error)
    except OSError:
        stream_error = "could not read the inventory, package selection or event stream"

    coverage = {key: results.get(key, "missing") for key in required}
    counts = Counter(coverage.values())
    skips = sorted(key for key, state in results.items() if state == "skip")
    ok = (stream_error is None and args.go_status == 0 and not build_failures
          and counts["pass"] == len(required)
          and "fail" not in packages.values() and "fail" not in results.values())
    lines = ["### Ordinary Go tests", "", f"- Go exit: {args.go_status}",
             f"- Coverage verdict: {'PASS' if ok else 'FAIL'}",
             f"- {counts['pass']}/{len(required)} mandatory PostgreSQL cases passed "
             f"({counts['skip']} skipped, {counts['fail']} failed, {counts['missing']} missing)",
             f"- Runtime skips: 0 expected, {len(skips)} unexpected",
             f"- Packages with no test files: {list(packages.values()).count('skip')}", "",
             "Build-tag exclusions are outside the ordinary suite. The separate `retention_drill` "
             "compile-only check intentionally matches no tests; neither counts as a runtime skip.", ""]
    if stream_error:
        lines.append(f"- Event stream invalid or incomplete: {stream_error}")
    for pkg, test in skips:
        evidence = diagnostics[pkg, test]
        reasons = sorted({f"{location}: {label}" for location, label in evidence if label})
        locations = ", ".join(sorted({location for location, _ in evidence}))
        if not reasons:
            reasons = [f"reason withheld or unavailable{f' ({locations})' if locations else ''}"]
        lines.append(f"- Unexpected skip {code_span(f'{pkg} {test}')}: {'; '.join(reasons)}")
    outcomes = {"skip": "skipped", "fail": "failed", "missing": "missing"}
    for (pkg, test), state in sorted(coverage.items()):
        if state != "pass":
            lines.append(f"- Mandatory {code_span(f'{pkg} {test}: {outcomes[state]}')}")
    for (pkg, test), state in sorted(results.items()):
        if state == "fail":
            locations = ", ".join(sorted({location for location, _ in diagnostics[pkg, test]}))
            lines.append(f"- Failed test {code_span(f'{pkg} {test}')}"
                         + (f" at {locations}" if locations else ""))
    lines.extend(f"- Failed package `{pkg}`" for pkg, state in sorted(packages.items()) if state == "fail")
    lines.extend(f"- Failed build `{build_id}`" for build_id in sorted(build_failures))
    report = "\n".join(lines) + "\n"
    print(report, end="")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as output:
            output.write(report)
    return args.go_status or (0 if ok else 1)


if __name__ == "__main__":
    raise SystemExit(main())
