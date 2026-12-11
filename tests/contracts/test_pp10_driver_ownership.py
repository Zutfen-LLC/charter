# SPDX-License-Identifier: Apache-2.0
"""Offline driver regressions; these do not qualify Docker/backend behavior."""
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/pp10_drill.sh"


class PP10DriverOwnershipTests(unittest.TestCase):
    def test_both_go_consumers_use_actual_controller_identity(self):
        source = SCRIPT.read_text()
        self.assertTrue('CONTROLLER_UID=$(id -u)' in source, 'driver did not capture actual controller UID')
        self.assertTrue('CONTROLLER_GID=$(id -g)' in source, 'driver did not capture actual controller GID')
        build = source[source.index('# Build the AC binary first'):source.index('# Only the drill test runs')]
        runner = source[source.index('OWN_GO=1'):source.index('TESTPID=$!')]
        for name, block in [('binary build', build), ('test runner', runner)]:
            with self.subTest(consumer=name):
                self.assertIn('--user "$CONTROLLER_UID:$CONTROLLER_GID"', block)
                self.assertIn('"$SOURCE":/src:ro', block)
                # Charter #89: both Go consumers share the gocache and keep
                # HOME per-attempt; no per-attempt build-cache copy remains.
                self.assertIn('-v "$GOCACHE_DIR":/gocache', block)
                self.assertIn('-v "$W/build-home":/build-home', block)
                self.assertIn('-e GOCACHE=/gocache', block)
                self.assertIn('-e HOME=/build-home', block)
                self.assertIn('GOMODCACHE=/mods', block)
                self.assertNotIn('build-cache', block)
                self.assertNotIn('GOCACHE=/cache', block)
                self.assertNotIn('HOME=/cache', block)

    def test_failed_real_marker_parser_never_acknowledges_or_provisions(self):
        source = SCRIPT.read_text()
        start = source.index('handle() {')
        end = source.index('\n# Build the AC binary first', start)
        function = source[start:end]
        # Use the actual production dispatch expression. A conditional call
        # silently disables errexit throughout a Bash function's body.
        calls = [line.strip() for line in source.splitlines() if re.match(r'^\s*handle "\$name"', line)]
        self.assertEqual(len(calls), 1)
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temporary:
            root = Path(temporary)
            (root / 'markers').mkdir()
            (root / 'public').mkdir()
            (root / 'markers/keygen.payload').write_text('not-json')
            (root / 'markers/keygen.request').write_text('1')
            env = os.environ.copy()
            env.update(W=str(root), NET='owned-offline-fixture', RUN_ID='fixture', ACSTORE=str(root / 'store'), PRIVATE=str(root / 'private'))
            shell = '''set -euo pipefail
log() { printf '%s\\n' "$*" >>"$W/actions"; }
docker() { printf 'DOCKER\\n' >>"$W/actions"; return 0; }
sleep() { return 0; }
''' + function + '\nname=keygen\n' + calls[0] + '\n'
            result = subprocess.run(['bash', '-c', shell], env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0, 'failed marker parser was reported successful')
            self.assertFalse((root / 'markers/keygen.done').exists(), 'failed action produced a success ACK')
            self.assertTrue((root / 'markers/keygen.request').exists(), 'failed action consumed its request')
            actions = (root / 'actions').read_text() if (root / 'actions').exists() else ''
            self.assertNotIn('DOCKER', actions, 'provisioning continued after the real parser failed')
            self.assertNotIn('host provisioned', actions, 'failure emitted a false provisioning success')

    def test_failed_restore_clear_never_copies_or_acknowledges(self):
        source = SCRIPT.read_text()
        function = source[source.index('handle() {'):source.index('\n# Build the AC binary first')]
        # q07r-rollback is the restored-copy (pgB) image rollback used by the
        # accepted Q-07 row; it must fail closed exactly like the pgA arms.
        for marker in ('q07-rollback', 'q08-rollback', 'q07r-rollback', 'q10-ac-restore'):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temporary:
                root = Path(temporary)
                (root / 'markers').mkdir()
                (root / f'markers/{marker}.request').touch()
                env = dict(os.environ, W=str(root), PGA='fixture-pg', PGB='fixture-pg-b', AC='fixture-ac')
                fixture = '''set -euo pipefail
log() { :; }
sleep() { :; }
wait_pg() { :; }
docker() {
    printf '%s\\n' "$1" >> "$W/actions"
    if [[ $1 == run ]]; then return 42; fi
    return 0
}
'''
                result = subprocess.run(['bash', '-c', fixture + function + '\nhandle "$1"\n', 'marker-test', marker],
                                        env=env, capture_output=True, text=True)
                self.assertEqual((root / 'actions').read_text().splitlines(), ['stop', 'run'])
                self.assertEqual(result.returncode, 42, result.stderr)
                self.assertTrue((root / f'markers/{marker}.request').is_file())
                self.assertFalse((root / f'markers/{marker}.done').exists())

    def test_restored_copy_snapshot_and_rollback_target_pgB_only_for_q07r(self):
        source = SCRIPT.read_text()
        function = source[source.index('handle() {'):source.index('\n# Build the AC binary first')]
        # Every docker invocation of the marker is recorded verbatim: the
        # accepted Q-07 row snapshots and rolls back the restored-copy image
        # (pgB) through the same proven arms, and the legacy pgA markers must
        # never be redirected to it.
        for marker in ('q07r-snapshot', 'q07r-rollback', 'q07-snapshot', 'q07-rollback', 'q08-rollback'):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temporary:
                root = Path(temporary)
                for name in ('markers', 'snaps'):
                    (root / name).mkdir()
                (root / f'markers/{marker}.request').touch()
                env = dict(os.environ, W=str(root), PGA='fixture-pg-a', PGB='fixture-pg-b', RUN_ID='fixture')
                fixture = '''set -euo pipefail
log() { :; }
sleep() { :; }
wait_pg() { docker exec "$1" psql; }
docker() { printf '%s\n' "$*" >> "$W/calls"; }
'''
                subprocess.run(['bash', '-c', fixture + function + '\nhandle "$1"\n', 'marker-test', marker],
                               env=env, capture_output=True, text=True, check=True)
                calls = (root / 'calls').read_text().splitlines()
                want, other = ('fixture-pg-b', 'fixture-pg-a') if marker.startswith('q07r-') else ('fixture-pg-a', 'fixture-pg-b')
                self.assertTrue(calls, marker)
                for call in calls:
                    with self.subTest(marker=marker, call=call):
                        self.assertIn(want, call)
                        self.assertNotIn(other, call)
                self.assertTrue((root / f'markers/{marker}.done').is_file())

    def test_dump_restores_source_archive_into_copy_database(self):
        # The legacy dump arm stays pinned to pgA:charter -> pgB:charter_copy
        # (the Q-06 restore into a separate database, never overwriting the
        # source image).
        source = SCRIPT.read_text()
        function = source[source.index('handle() {'):source.index('\n# Build the AC binary first')]
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temporary:
            root = Path(temporary)
            for name in ('markers', 'snaps', 'out'):
                (root / name).mkdir()
            (root / 'markers/dump.request').touch()
            (root / 'markers/dump.payload').write_text('{"schema":"fixture","roles":[]}')
            fake = root / 'docker'
            fake.write_text('''#!/usr/bin/env python3
import os, pathlib, sys
root = pathlib.Path(os.environ['W'])
args = sys.argv[1:]
with (root / 'calls').open('a') as out: out.write(' '.join(args) + '\\n')
if '-Atq' in args:
    sys.stdin.read()
    print('owned')
''')
            fake.chmod(0o700)
            env = dict(os.environ, W=str(root), PGA='fixture-pg-a', PGB='fixture-pg-b', RUN_ID='fixture',
                       PATH=f"{root}:{os.environ['PATH']}")
            subprocess.run(['bash', '-c', 'set -euo pipefail\nlog() { :; }\n' + function + '\nhandle "$1"\n', 'marker-test', 'dump'],
                           env=env, capture_output=True, text=True, check=True)
            calls = (root / 'calls').read_text().splitlines()
            dump = [call for call in calls if 'pg_dump' in call]
            restored = [call for call in calls if 'pg_restore' in call]
            self.assertEqual(len(dump), 1, calls)
            self.assertEqual(len(restored), 1, calls)
            self.assertIn('fixture-pg-a', dump[0])
            self.assertNotIn('fixture-pg-b', dump[0])
            self.assertIn('charter ', dump[0])
            self.assertTrue(any('CREATE DATABASE charter_copy OWNER charter' in call for call in calls), calls)
            self.assertTrue(any('DROP DATABASE IF EXISTS charter_copy' in call for call in calls), calls)
            self.assertIn('-d charter_copy', restored[0])
            self.assertTrue((root / 'snaps/dump.custom').is_file())
            self.assertTrue((root / 'out/restore.log').is_file())
            self.assertTrue((root / 'markers/dump.done').is_file())
            self.assertFalse((root / 'markers/dump.request').exists())

    def test_dump_arm_provisions_every_referenced_app_group(self):
        # The pgA schema dump's ACLs reference the product NOLOGIN groups
        # charter_evidence_app, charter_workspace_app, charter_budget_app
        # and charter_records_app (migration 0024), plus the synthetic
        # groups and per-fixture synthetic logins. pg_restore runs with
        # --exit-on-error on pgB, where none of the product groups exist
        # unless the dump arm provisions them first: a missing group aborts
        # the restore at the first GRANT that references it. The synthetic
        # groups are provisioned by the pgB bootstrap block and validated,
        # like the product groups, by the dump arm's drift-check loop.
        source = SCRIPT.read_text()
        self.assertIn(
            "groups = ('charter_evidence_app', 'charter_workspace_app', "
            "'charter_budget_app', 'charter_records_app')", source)
        self.assertIn(
            "for group in (*groups, 'charter_synthetic_inspection', "
            "'charter_synthetic_recovery'):", source)
        self.assertIn('CREATE ROLE charter_synthetic_inspection NOLOGIN;', source)
        self.assertIn('CREATE ROLE charter_synthetic_recovery NOLOGIN;', source)
        provisioning = re.findall(
            r"'([^']+)'",
            source[source.index('groups = ('):source.index(')\n', source.index('groups = ('))])
        self.assertEqual(
            provisioning,
            ['charter_evidence_app', 'charter_workspace_app',
             'charter_budget_app', 'charter_records_app'])
        drift = provisioning + ['charter_synthetic_inspection', 'charter_synthetic_recovery']
        function = source[source.index('handle() {'):source.index('\n# Build the AC binary first')]
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temporary:
            root = Path(temporary)
            for name in ('markers', 'snaps', 'out'):
                (root / name).mkdir()
            (root / 'markers/dump.request').touch()
            (root / 'markers/dump.payload').write_text('{"schema":"fixture","roles":[]}')
            fake = root / 'docker'
            fake.write_text('''#!/usr/bin/env python3
import os, pathlib, sys
root = pathlib.Path(os.environ['W'])
args = sys.argv[1:]
with (root / 'calls').open('a') as out: out.write(' '.join(args) + '\\n')
if '-Atq' in args:
    with (root / 'queries').open('a') as out: out.write(sys.stdin.read() + '\\n')
    print('owned')
''')
            fake.chmod(0o700)
            env = dict(os.environ, W=str(root), PGA='fixture-pg-a', PGB='fixture-pg-b', RUN_ID='fixture',
                       PATH=f"{root}:{os.environ['PATH']}")
            subprocess.run(['bash', '-c', 'set -euo pipefail\nlog() { :; }\n' + function + '\nhandle "$1"\n', 'marker-test', 'dump'],
                           env=env, capture_output=True, text=True, check=True)
            calls = (root / 'calls').read_text().splitlines()
            restored = [index for index, call in enumerate(calls) if 'pg_restore' in call]
            self.assertEqual(len(restored), 1, calls)
            for group in provisioning:
                creates = [index for index, call in enumerate(calls)
                           if f'CREATE ROLE {group} NOLOGIN' in call]
                self.assertEqual(len(creates), 1, (group, calls))
                self.assertLess(creates[0], restored[0], (group, calls))
                self.assertIn('fixture-pg-b', calls[creates[0]])
            queries = (root / 'queries').read_text()
            for group in drift:
                self.assertIn(f"r.rolname='{group}'", queries)
            self.assertTrue((root / 'markers/dump.done').is_file())
            self.assertFalse((root / 'markers/dump.request').exists())

    def test_q07l_dump_captures_restored_copy_archive_without_restoring(self):
        # The Q-07 supported logical-restore capture arm dumps the
        # restored-copy image itself (pgB:charter_copy) at the checkpoint
        # and restores nothing: no second tenant database is ever created
        # on the pgB image, so the granted lineage stays bound to exactly
        # one database. The replacement of that same bound database is the
        # separate q07l-replace arm.
        source = SCRIPT.read_text()
        function = source[source.index('handle() {'):source.index('\n# Build the AC binary first')]
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temporary:
            root = Path(temporary)
            for name in ('markers', 'snaps', 'out'):
                (root / name).mkdir()
            (root / 'markers/q07l-dump.request').touch()
            (root / 'markers/q07l-dump.payload').write_text('{"schema":"fixture","roles":[]}')
            fake = root / 'docker'
            fake.write_text('''#!/usr/bin/env python3
import os, pathlib, sys
root = pathlib.Path(os.environ['W'])
args = sys.argv[1:]
with (root / 'calls').open('a') as out: out.write(' '.join(args) + '\\n')
if '-Atq' in args:
    sys.stdin.read()
    print('owned')
''')
            fake.chmod(0o700)
            env = dict(os.environ, W=str(root), PGA='fixture-pg-a', PGB='fixture-pg-b', RUN_ID='fixture',
                       PATH=f"{root}:{os.environ['PATH']}")
            subprocess.run(['bash', '-c', 'set -euo pipefail\nlog() { :; }\n' + function + '\nhandle "$1"\n', 'marker-test', 'q07l-dump'],
                           env=env, capture_output=True, text=True, check=True)
            calls = (root / 'calls').read_text().splitlines()
            dump = [call for call in calls if 'pg_dump' in call]
            self.assertEqual(len(dump), 1, calls)
            self.assertIn('fixture-pg-b', dump[0])
            self.assertNotIn('fixture-pg-a', dump[0])
            self.assertIn('charter_copy', dump[0])
            self.assertEqual([call for call in calls if 'pg_restore' in call], [], calls)
            self.assertFalse(any('DROP DATABASE' in call or 'CREATE DATABASE' in call for call in calls), calls)
            self.assertFalse(any('charter_q07l' in call for call in calls), calls)
            self.assertTrue((root / 'snaps/q07l.custom').is_file())
            self.assertFalse((root / 'out/q07l-restore.log').exists())
            self.assertTrue((root / 'markers/q07l-dump.done').is_file())
            self.assertFalse((root / 'markers/q07l-dump.request').exists())

    def test_q07l_replace_replaces_the_bound_copy_database_in_place(self):
        # The Q-07 supported logical-replacement arm replaces the already
        # bound serving database (pgB:charter_copy) from its own captured
        # checkpoint archive: a plain drop (no force option, so it fails
        # closed on any residual session or prepared transaction), a
        # recreate with the same name and owner on the same pgB image, and
        # a pg_restore with errors fatal. It never touches pgA and never
        # creates a second tenant database.
        source = SCRIPT.read_text()
        function = source[source.index('handle() {'):source.index('\n# Build the AC binary first')]
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temporary:
            root = Path(temporary)
            for name in ('markers', 'snaps', 'out'):
                (root / name).mkdir()
            (root / 'markers/q07l-replace.request').touch()
            (root / 'snaps/q07l.custom').write_bytes(b'fixture-archive')
            fake = root / 'docker'
            fake.write_text('''#!/usr/bin/env python3
import os, pathlib, sys
root = pathlib.Path(os.environ['W'])
args = sys.argv[1:]
with (root / 'calls').open('a') as out: out.write(' '.join(args) + '\\n')
''')
            fake.chmod(0o700)
            env = dict(os.environ, W=str(root), PGA='fixture-pg-a', PGB='fixture-pg-b', RUN_ID='fixture',
                       PATH=f"{root}:{os.environ['PATH']}")
            subprocess.run(['bash', '-c', 'set -euo pipefail\nlog() { :; }\n' + function + '\nhandle "$1"\n', 'marker-test', 'q07l-replace'],
                           env=env, capture_output=True, text=True, check=True)
            calls = (root / 'calls').read_text().splitlines()
            drops = [call for call in calls if 'DROP DATABASE' in call]
            creates = [call for call in calls if 'CREATE DATABASE' in call]
            restores = [call for call in calls if 'pg_restore' in call]
            self.assertEqual(len(drops), 1, calls)
            self.assertEqual(len(creates), 1, calls)
            self.assertEqual(len(restores), 1, calls)
            self.assertIn('DROP DATABASE charter_copy', drops[0])
            self.assertNotIn('IF EXISTS', drops[0])
            self.assertNotIn('FORCE', drops[0])
            self.assertIn('CREATE DATABASE charter_copy OWNER charter', creates[0])
            self.assertIn('-d charter_copy', restores[0])
            for call in calls:
                self.assertNotIn('fixture-pg-a', call)
                self.assertNotIn('charter_q07l', call)
            self.assertTrue((root / 'out/q07l-restore.log').is_file())
            self.assertTrue((root / 'markers/q07l-replace.done').is_file())
            self.assertFalse((root / 'markers/q07l-replace.request').exists())

    def test_failed_archive_restore_does_not_acknowledge(self):
        source = SCRIPT.read_text()
        function = source[source.index('handle() {'):source.index('\n# Build the AC binary first')]
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temporary:
            root = Path(temporary)
            for name in ('markers', 'snaps', 'out'):
                (root / name).mkdir()
            (root / 'markers/dump.request').touch()
            (root / 'markers/dump.payload').write_text('{"schema":"fixture","roles":[]}')
            env = dict(os.environ, W=str(root), PGA='fixture-pg-a', PGB='fixture-pg-b', RUN_ID='fixture')
            # Intercept both the Python subprocess's Docker executable and the
            # host shell's Docker calls. Refuse at the actual restore command.
            fake = root / 'docker'
            fake.write_text('''#!/bin/sh
printf '%s\\n' "$*" >> "$W/actions"
case "$*" in
    *pg_restore*|*ON_ERROR_STOP=0*) exit 42 ;;
    *"-Atq"*) cat >/dev/null; printf 'owned\\n' ;;
esac
exit 0
''')
            fake.chmod(0o700)
            env['PATH'] = f"{root}:{env['PATH']}"
            result = subprocess.run(['bash', '-c', 'set -euo pipefail\nlog() { :; }\n' + function + '\nhandle dump\n'],
                                    env=env, capture_output=True, text=True)
            actions = (root / 'actions').read_text()
            self.assertTrue('pg_restore' in actions or 'ON_ERROR_STOP=0' in actions, actions)
            self.assertEqual(result.returncode, 42, result.stderr)
            self.assertTrue((root / 'markers/dump.request').exists())
            self.assertFalse((root / 'markers/dump.done').exists())

    def test_failed_q07l_replacement_does_not_acknowledge(self):
        # A failed logical replacement (here: pg_restore refusing) must never
        # write the marker's done acknowledgement, exactly like the legacy
        # restore arm: the fixture's drillWait would fail loudly.
        source = SCRIPT.read_text()
        function = source[source.index('handle() {'):source.index('\n# Build the AC binary first')]
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temporary:
            root = Path(temporary)
            for name in ('markers', 'snaps', 'out'):
                (root / name).mkdir()
            (root / 'markers/q07l-replace.request').touch()
            (root / 'snaps/q07l.custom').write_bytes(b'not-an-archive')
            fake = root / 'docker'
            fake.write_text('''#!/bin/sh
printf '%s\\n' "$*" >> "$W/actions"
case "$*" in
    *pg_restore*) exit 42 ;;
esac
exit 0
''')
            fake.chmod(0o700)
            env = dict(os.environ, W=str(root), PGA='fixture-pg-a', PGB='fixture-pg-b', RUN_ID='fixture')
            env['PATH'] = f"{root}:{env['PATH']}"
            result = subprocess.run(['bash', '-c', 'set -euo pipefail\nlog() { :; }\n' + function + '\nhandle q07l-replace\n'],
                                    env=env, capture_output=True, text=True)
            actions = (root / 'actions').read_text()
            self.assertIn('pg_restore', actions)
            self.assertIn('DROP DATABASE charter_copy', actions)
            self.assertEqual(result.returncode, 42, result.stderr)
            self.assertTrue((root / 'markers/q07l-replace.request').exists())
            self.assertFalse((root / 'markers/q07l-replace.done').exists())

    def test_archive_refuses_simulated_group_parent_before_copy(self):
        # Offline actual-handler control: the fake catalog models a benign
        # NOLOGIN parent edge, not an actual PostgreSQL query result.
        source = SCRIPT.read_text()
        function = source[source.index('handle() {'):source.index('\n# Build the AC binary first')]
        with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as temporary:
            root = Path(temporary)
            for name in ('markers', 'snaps', 'out'):
                (root / name).mkdir()
            (root / 'markers/dump.request').touch()
            (root / 'markers/dump.payload').write_text(
                '{"schema":"fixture","roles":[{"name":"charter_syn_test","password":"synthetic","group":"charter_synthetic_inspection"}]}')
            fake = root / 'docker'
            fake.write_text('''#!/usr/bin/env python3
import os, pathlib, sys
root = pathlib.Path(os.environ['W'])
args = ' '.join(sys.argv[1:])
with (root / 'actions').open('a') as out: out.write(args + '\\n')
if '-Atq' in sys.argv:
    sql = sys.stdin.read()
    with (root / 'queries').open('a') as out: out.write(sql + '\\n')
    # Synthetic catalog: all group attributes are least-privilege, but the
    # inspection group has one harmless parent. A parent-edge query refuses.
    if 'pg_auth_members' in sql and 'm.member=r.oid' in sql and 'NOT EXISTS' in sql and "r.rolname='charter_synthetic_inspection'" in sql:
        print('conflict')
    else:
        print('owned')
''')
            fake.chmod(0o700)
            env = dict(os.environ, W=str(root), PGA='fixture-pg-a', PGB='fixture-pg-b', RUN_ID='fixture', PATH=f"{root}:{os.environ['PATH']}")
            result = subprocess.run(['bash', '-c', 'set -euo pipefail\nlog() { :; }\n' + function + '\nhandle dump\n'], env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0, 'simulated parent edge accepted')
            self.assertIn('refusing conflicting fixture group', result.stderr)
            self.assertTrue((root / 'markers/dump.request').exists())
            self.assertFalse((root / 'markers/dump.done').exists())
            actions = (root / 'actions').read_text()
            self.assertNotIn('DROP DATABASE', actions)
            self.assertNotIn('CREATE DATABASE', actions)
            self.assertNotIn('pg_restore', actions)
            self.assertNotIn('PGPASSWORD=', actions)
            self.assertNotIn('CREATE ROLE charter_syn_test', actions)
            self.assertNotIn('ALTER ROLE', actions)
            self.assertNotIn('GRANT charter_synthetic_inspection', actions)
            queries = (root / 'queries').read_text()
            self.assertIn('NOT EXISTS', queries)
            self.assertIn('m.member=r.oid', queries)


if __name__ == '__main__':
    unittest.main()
