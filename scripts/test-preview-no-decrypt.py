#!/usr/bin/env python3
# Copyright 2026, Pulumi Corporation.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Run the no-decrypt CLI regression with a built CLI, Node host, and fork SDK."""

import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


PROGRAM = """
const assert = require("node:assert/strict");
if (process.env.PROGRAM_CANARY) {
    require("node:fs").writeFileSync(process.env.PROGRAM_CANARY, "executed");
}
const pulumi = require("@pulumi/pulumi");

if (pulumi.getStack() === "source") {
    exports.public = "cross-stack-public";
    exports.private = pulumi.secret("synthetic-state-plaintext");
} else {
    if (!process.env.OMIT_PROTECTED) {
        new pulumi.ComponentResource(
            "local:example:Protected", "protected", { message: process.env.PUBLIC_MESSAGE || "before" },
            { protect: true },
        );
    }
    const config = new pulumi.Config();
    const mixed = config.requireObject("mixed");
    const state = new pulumi.StackReference("organization/fixture/source");
    const bool = config.requireSecretBoolean("bool");
    if (process.env.EXPECT_MISSING_OUTPUT) {
        exports.missing = state.requireOutput("missing");
    }
    const publicOutput = state.requireOutput("public");
    const privateOutput = state.requireOutput("private");
    exports.validated = (async () => {
        const redacted = process.env.EXPECT_REDACTED === "true";
        assert.equal(mixed.values[0], "v2:public-literal");
        assert.equal(config.require("defaulted"), "project-default");
        assert.equal(await publicOutput.promise(), "cross-stack-public");
        assert.equal(await publicOutput.isSecret, false);
        for (const value of [bool, privateOutput]) {
            assert.equal(await value.isSecret, true);
            assert.equal(await value.isKnown, !redacted);
            let applied = false;
            await value.apply(() => { applied = true; }).promise();
            assert.equal(applied, !redacted);
        }
        if (redacted) {
            assert.ok(pulumi.isUnknown(mixed.values[1]));
        } else {
            assert.equal(mixed.values[1], "synthetic-config-plaintext");
            assert.equal(await bool.promise(), true);
            assert.equal(await privateOutput.promise(), "synthetic-state-plaintext");
        }
        return true;
    })();
}
"""


PROJECT = """\
name: fixture
runtime: nodejs
config:
  bool:
    type: boolean
    secret: true
  defaulted:
    type: string
    default: project-default
"""


def inventory(root, log_dir):
    return {
        path.relative_to(root): path.read_bytes() if path.is_file() else None
        for path in root.rglob("*")
        if not path.is_symlink() and not path.is_relative_to(log_dir)
    }


def get_ciphertexts(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "ciphertext":
                yield child
            else:
                yield from get_ciphertexts(child)
    elif isinstance(value, list):
        for child in value:
            yield from get_ciphertexts(child)


def test(cli_dir, sdk):
    with tempfile.TemporaryDirectory(prefix="preview-no-decrypt-") as tmp:
        root = Path(tmp)
        project = root / "project"
        project.mkdir()
        home = root / "pulumi-home"
        home.mkdir()
        backend = root / "backend"
        backend.mkdir()
        package = project / "node_modules" / "@pulumi"
        package.mkdir(parents=True)
        (package / "pulumi").symlink_to(sdk, target_is_directory=True)
        (project / "package.json").write_text('{"name":"fixture","private":true}', encoding="utf-8")
        (project / "index.js").write_text(PROGRAM, encoding="utf-8")
        project_file = project / "Pulumi.yaml"
        project_file.write_text(PROJECT, encoding="utf-8")

        env = {key: value for key, value in os.environ.items() if not key.startswith("PULUMI_")}
        env.update(
            PATH=os.pathsep.join([str(cli_dir), env["PATH"]]),
            PULUMI_HOME=str(home),
            PULUMI_CONFIG_PASSPHRASE="fixture passphrase",
            PULUMI_SKIP_UPDATE_CHECK="true",
            PULUMI_ENABLE_STREAMING_JSON_PREVIEW="true",
        )
        fixture_flags = ["EXPECT_REDACTED", "EXPECT_MISSING_OUTPUT", "PROGRAM_CANARY", "PUBLIC_MESSAGE", "OMIT_PROTECTED"]
        for fixture_flag in fixture_flags:
            env.pop(fixture_flag, None)

        def run(*args, expected=None, extra_env=None):
            result = subprocess.run(
                [str(cli_dir / "pulumi"), *args, "--non-interactive"],
                cwd=project,
                env=env | (extra_env or {}),
                capture_output=True,
                text=True,
                timeout=90,
            )
            if expected is None:
                assert result.returncode == 0, (args, result.stdout, result.stderr)
            else:
                assert result.returncode != 0, (args, result.stdout, result.stderr)
                assert expected in result.stdout or expected in result.stderr, (args, result.stdout, result.stderr)
            return result

        run("login", backend.as_uri())
        run("stack", "init", "source", "--secrets-provider", "passphrase")
        run("config", "set", "bool", "true", "--secret")
        run("up", "--stack", "source", "--yes", "--skip-preview")
        run("stack", "init", "target", "--secrets-provider", "passphrase")
        run("config", "set", "bool", "true", "--secret")
        run("config", "set", "mixed.values[0]", "v2:public-literal", "--path", "--plaintext")
        run("config", "set", "mixed.values[1]", "synthetic-config-plaintext", "--path", "--secret")
        run("up", "--stack", "target", "--yes", "--skip-preview")
        run("preview", "--stack", "target", "--json",
            extra_env={"PULUMI_NODEJS_PREVIEW_NO_DECRYPT": "1"})

        project_file.write_text(PROJECT + "options:\n  refresh: always\n", encoding="utf-8")
        unreadable = {"PULUMI_CONFIG_PASSPHRASE": "wrong fixture passphrase", "EXPECT_REDACTED": "true"}
        run("preview", "--stack", "target", "--refresh=false", expected="passphrase", extra_env=unreadable)
        # Use a separate resolver target so the built fork SDK is never modified.
        unmarked_sdk = root / "unmarked-sdk"
        unmarked_sdk.mkdir()
        for member in sdk.iterdir():
            if member.name != "package.json":
                (unmarked_sdk / member.name).symlink_to(member, target_is_directory=member.is_dir())
        manifest_path = unmarked_sdk / "package.json"
        manifest = json.loads((sdk / "package.json").read_bytes())
        del manifest["pulumi"]["previewNoDecrypt"]
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        sdk_link = package / "pulumi"
        sdk_link.unlink()
        sdk_link.symlink_to(unmarked_sdk, target_is_directory=True)
        canary = root / "program-executed"
        run("preview", "--no-decrypt", "--refresh=false", expected="requires the fork @pulumi/pulumi",
            extra_env=unreadable | {"PROGRAM_CANARY": str(canary)})
        assert not canary.exists()
        sdk_link.unlink()
        sdk_link.symlink_to(sdk, target_is_directory=True)

        log_dir = home / "logs"
        before_logs = set(log_dir.glob("*.log"))
        before = inventory(root, log_dir)

        def assert_inventory_unchanged():
            after = inventory(root, log_dir)
            changed = sorted(str(path) for path in before.keys() | after.keys()
                             if path not in before or path not in after or before[path] != after[path])
            assert not changed, changed

        run("preview", "--no-decrypt", expected="cannot be used with refresh", extra_env=unreadable)
        run("preview", "--no-decrypt", "--refresh", expected="cannot be used with refresh", extra_env=unreadable)
        run("preview", "--no-decrypt", "--save-plan", "plan.json", expected="--save-plan", extra_env=unreadable)
        run("preview", "--no-decrypt", "--refresh=false",
            expected="Required output 'missing' does not exist on stack 'organization/fixture/source'",
            extra_env=unreadable | {"EXPECT_MISSING_OUTPUT": "true"})
        result = run("preview", "--no-decrypt", "--refresh=false", "--json",
                     extra_env=unreadable | {"PUBLIC_MESSAGE": "after"})

        events = [json.loads(line) for line in result.stdout.splitlines()]
        assert any("summaryEvent" in event for event in events), result.stdout
        urn = "urn:pulumi:target::fixture::local:example:Protected::protected"
        component_steps = [
            event["resourcePreEvent"]["metadata"]
            for event in events
            if event.get("resourcePreEvent", {}).get("metadata", {}).get("urn") == urn
        ]
        assert len(component_steps) == 1, component_steps
        step = component_steps[0]
        assert step["op"] == "update", step
        assert step["old"]["inputs"]["message"] == "before", step
        assert step["new"]["inputs"]["message"] == "after", step
        assert_inventory_unchanged()

        blocked = run("preview", "--no-decrypt", "--refresh=false",
                      expected=f'resource "{urn}" cannot be deleted',
                      extra_env=unreadable | {"OMIT_PROTECTED": "true"})
        assert "because it is protected" in blocked.stdout + blocked.stderr
        assert_inventory_unchanged()
        leaks = ["synthetic-config-plaintext", "synthetic-state-plaintext"]
        config = project / "Pulumi.target.yaml"
        for line in config.read_text(encoding="utf-8").splitlines():
            if "secure:" in line:
                leaks.append(line.split("secure:", 1)[1].strip().strip("'\""))
        checkpoints = sorted((backend / ".pulumi" / "stacks").rglob("*.json"))
        assert len(checkpoints) == 2, checkpoints
        for checkpoint in checkpoints:
            leaks.extend(get_ciphertexts(json.loads(checkpoint.read_bytes())))
        assert len(leaks) > 4, leaks
        logs = [gzip.decompress(log.read_bytes()).decode() for log in set(log_dir.glob("*.log")) - before_logs]
        preview_output = [result.stdout, result.stderr, blocked.stdout, blocked.stderr, *logs]
        for leak in leaks:
            assert all(leak not in output for output in preview_output), "secret leaked in preview output"


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} CLI_BIN_DIR BUILT_NODE_SDK_DIR")
    test(*(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
