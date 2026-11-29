// Copyright 2016, Pulumi Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import * as assert from "assert";
import * as pulumi from "..";

class TestMocks implements pulumi.runtime.Mocks {
    constructor(
        readonly outputs: any,
        readonly secretOutputNames?: string[],
    ) {}

    call(args: pulumi.runtime.MockCallArgs): Record<string, any> {
        throw new Error(`unknown function ${args.token}`);
    }

    newResource(args: pulumi.runtime.MockResourceArgs): {
        id: string | undefined;
        state: Record<string, any>;
    } {
        switch (args.type) {
            case "pulumi:pulumi:StackReference":
                return {
                    id: `${args.name}_id`,
                    state: {
                        name: args.inputs.name,
                        outputs: this.outputs,
                        secretOutputNames: this.secretOutputNames,
                    },
                };
            default:
                throw new Error(`unknown type ${args.type}`);
        }
    }
}

describe("StackReference.getOutputDetails", () => {
    // The two tests don't share a mock because in the JS SDK,
    // if a map item is a secret, the entire map gets promoted to secret.

    it("supports plain text", async () => {
        pulumi.runtime.setMocks(
            new TestMocks({
                bucket: "mybucket-1234",
            }),
        );
        const ref = new pulumi.StackReference("foo");

        assert.deepStrictEqual(await ref.getOutputDetails("bucket"), {
            value: "mybucket-1234",
        });
    });

    it("supports secrets", async () => {
        pulumi.runtime.setMocks(
            new TestMocks({
                password: pulumi.secret("supersecretpassword"),
            }),
        );
        const ref = new pulumi.StackReference("foo");

        assert.deepStrictEqual(await ref.getOutputDetails("password"), {
            secretValue: "supersecretpassword",
        });
    });

    it("types applies correctly", async () => {
        const passwordValue = "supersecretpassword";
        pulumi.runtime.setMocks(
            new TestMocks({
                password: pulumi.secret(passwordValue),
            }),
        );
        const ref = new pulumi.StackReference("foo");
        const password: pulumi.Output<number> = ref.outputs["password"].apply((x) => x.length);

        assert.deepStrictEqual(await password.promise(), passwordValue.length);
    });
});

describe("StackReference with unknown outputs", () => {
    it("keeps public outputs while redacted secrets stay unknown", async () => {
        pulumi.runtime.setMocks(
            new TestMocks({ public: "hello", private: pulumi.secret(pulumi.unknown) }, ["private"]),
            "project",
            "stack",
            true,
        );
        const ref = new pulumi.StackReference("foo");
        for (const output of [ref.getOutput("public"), ref.requireOutput("public")]) {
            assert.strictEqual(await output.isKnown, true);
            assert.strictEqual(await output.isSecret, false);
            assert.strictEqual(await output.promise(), "hello");
        }
        for (const output of [ref.getOutput("private"), ref.requireOutput("private")]) {
            assert.strictEqual(await output.isKnown, false);
            assert.strictEqual(await output.isSecret, true);
            assert.ok(pulumi.isUnknown(await output.promise(true)));
            let applied = false;
            await output
                .apply(() => {
                    applied = true;
                })
                .promise();
            assert.strictEqual(applied, false);
        }
        const missing = ref.getOutput("missing");
        assert.strictEqual(await missing.isKnown, true);
        assert.strictEqual(await missing.promise(), undefined);
    });

    it("handles an entirely unknown output map or requested name", async () => {
        pulumi.runtime.setMocks(new TestMocks(pulumi.unknown), "project", "stack", true);
        const ref = new pulumi.StackReference("foo");
        assert.strictEqual(await ref.getOutput("any").isKnown, false);
        assert.strictEqual(await ref.requireOutput("any").isKnown, false);
        assert.strictEqual(await ref.getOutput(pulumi.output(pulumi.unknown as unknown as string)).isKnown, false);
    });
});
