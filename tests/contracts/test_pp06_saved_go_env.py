"""Exercise PP06's Go environment bindings with the real Go on PATH."""
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PRIVATE = "github.com/pp06-goenv-regression"
DEPENDENCY = PRIVATE + "/missing"


class Pp06SavedGoEnv(unittest.TestCase):
    def test_saved_go_config_cannot_enable_direct_lookup(self):
        script = (ROOT / "scripts/pp06-prepare.sh").read_text()
        # Replay the shipped shell from the post-verification executable check
        # through the first Go invocations, including the actual go-env.sh
        # generator. This keeps ordinary CI independent of Docker image and
        # distribution-archive acquisition without replacing Go with a stub.
        start = script.index('[[ -x $go_bin ]]')
        stop = script.index('# --- SeaweedFS storage binary')
        binding = script[start:stop]
        verify_start = script.index('GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off ')
        verify_stop = script.index('\nsay "module_cache=', verify_start)
        verify = script[verify_start:verify_stop]

        with tempfile.TemporaryDirectory() as work:
            work = Path(work)
            tools = work / "pp06-tools"
            tools.mkdir()
            go = subprocess.run(
                ["go", "env", "-json", "GOVERSION", "GOHOSTOS", "GOHOSTARCH", "GOROOT"],
                cwd=work, env={"PATH": os.environ["PATH"], "HOME": str(work),
                               "GOENV": "off", "GOTOOLCHAIN": "local"},
                capture_output=True, text=True, check=True, timeout=30,
            )
            toolchain = json.loads(go.stdout)
            version = (f'go version {toolchain["GOVERSION"]} '
                       f'{toolchain["GOHOSTOS"]}/{toolchain["GOHOSTARCH"]}')
            (tools / "go").symlink_to(toolchain["GOROOT"], target_is_directory=True)
            go_bin = tools / "go/bin/go"
            saved = work / "saved-go-env"
            saved.write_text(f"GOFLAGS=-trimpath\nGOPRIVATE={PRIVATE}\n")
            (work / "go.mod").write_text(
                f"module example.invalid/pp06-goenv-regression\n\n"
                f"go 1.24.7\n\nrequire {DEPENDENCY} v1.0.0\n"
            )
            # Go recognizes github.com statically, so the direct path reaches
            # Git without a vanity-domain HTTP probe. No real Git may run.
            git_log = work / "git.log"
            git_guard = work / "git"
            git_guard.write_text(
                '#!/bin/sh\nprintf "GIT BLOCKED: %s\\n" "$*" >> "$GIT_LOG"\n'
                'printf "GIT BLOCKED\\n" >&2\nexit 91\n'
            )
            git_guard.chmod(0o700)
            env = {"HOME": str(work), "PATH": f"{work}:{os.defpath}",
                   "GOENV": str(saved), "GIT_LOG": str(git_log),
                   "GIT_ALLOW_PROTOCOL": "", "LC_ALL": "C"}
            probe = '"$go_bin" env -json GOENV GOFLAGS GOPRIVATE GONOPROXY GOPROXY GOSUMDB GOROOT'
            control = subprocess.run(
                [go_bin, "env", "-json", "GOFLAGS", "GOPRIVATE"], env=env,
                cwd=work, capture_output=True, text=True, check=True, timeout=30,
            )
            self.assertEqual(json.loads(control.stdout),
                             {"GOFLAGS": "-trimpath", "GOPRIVATE": PRIVATE})
            prelude = ('tools="$HOME/pp06-tools"\ngo_bin="$tools/go/bin/go"\n'
                       # Only this fixture substitutes the version tied to the
                       # real Go under test. Native preparation keeps its pin.
                       'GO_VERSION_STRING="$TEST_GO_VERSION"\n'
                       'say(){ printf "%s\\n" "$*" >&2; }\n'
                       'die(){ say "$*"; exit 1; }\n')
            for path, commands in (
                ("prepare", f"PP06_VERIFY_ONLY=1\n{binding}\n{probe}\n{verify}"),
                ("sourced driver", 'set -a; . "$HOME/pp06-tools/go-env.sh"; set +a\n'
                 'export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off\n'
                 f'{probe}\n"$go_bin" mod download {DEPENDENCY}@v1.0.0'),
            ):
                with self.subTest(path=path):
                    git_log.write_text("")
                    result = subprocess.run(
                        ["bash", "-eu", "-o", "pipefail", "-c", prelude + commands],
                        env={**env, "TEST_GO_VERSION": version,
                             "GOMODCACHE": str(work / path.split()[0])},
                        cwd=work, capture_output=True, text=True, timeout=30,
                    )
                    git_calls = git_log.read_text()
                    detail = (f"{path}: exit={result.returncode}\n{result.stdout}"
                              f"{result.stderr}\nGit calls:\n{git_calls}")
                    self.assertEqual(result.returncode, 1, detail)
                    # go env reports no configuration path for GOENV=off.
                    self.assertEqual(json.loads(result.stdout), {
                        "GOENV": "", "GOFLAGS": "", "GOPRIVATE": "", "GONOPROXY": "",
                        "GOPROXY": "off", "GOSUMDB": "off", "GOROOT": str(tools / "go"),
                    }, detail)
                    self.assertIn("module lookup disabled by GOPROXY=off", result.stderr, detail)
                    self.assertEqual(git_calls, "", detail)
            self.assertEqual(saved.read_text(), f"GOFLAGS=-trimpath\nGOPRIVATE={PRIVATE}\n")
