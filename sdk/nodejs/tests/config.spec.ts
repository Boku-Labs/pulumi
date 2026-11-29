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
import { Config, isUnknown, Output, runtime } from "../index";

describe("config", () => {
    const modeEnv = "PULUMI_NODEJS_PREVIEW_NO_DECRYPT";

    it("returns typed root secrets as unknown during a secret-blind preview", async () => {
        const sentinel = "\x00pulumi:no-decrypt:v1\x00";
        const config = new Config("pkg");
        runtime.setAllConfig({ "pkg:scalar": sentinel, "pkg:public": sentinel }, ["pkg:scalar"]);
        runtime._setIsDryRun(true);
        try {
            assert.strictEqual(await config.requireSecret("scalar").promise(), sentinel);
            process.env[modeEnv] = "1";
            const secrets = [
                config.getSecret("scalar", { allowedValues: ["valid"] }),
                config.requireSecret("scalar", { minLength: 100 }),
                config.getSecretNumber("scalar", { min: 100 }),
                config.requireSecretNumber("scalar"),
                config.getSecretBoolean("scalar"),
                config.requireSecretBoolean("scalar"),
                config.getSecretObject("scalar"),
                config.requireSecretObject("scalar"),
            ];
            for (const secret of secrets) {
                assert.ok(secret);
                assert.strictEqual(await secret.isKnown, false);
                assert.strictEqual(await secret.isSecret, true);
                assert.ok(isUnknown(await secret.promise(true)));
                let applied = false;
                await secret
                    .apply(() => {
                        applied = true;
                    })
                    .promise();
                assert.strictEqual(applied, false);
            }
            const unknownGetterError = /Configuration 'pkg:scalar' is unknown/;
            assert.throws(() => config.requireNumber("scalar"), unknownGetterError);
            assert.throws(() => config.getBoolean("scalar"), unknownGetterError);
            assert.throws(() => config.requireObject("scalar"), unknownGetterError);
            assert.throws(() => config.require("scalar"), unknownGetterError);
            assert.strictEqual(config.getSecretBoolean("missing"), undefined);
            assert.throws(() => config.requireSecretNumber("missing"), /Missing required configuration variable/);
            assert.strictEqual(config.require("public"), sentinel);

            runtime._setIsDryRun(false);
            assert.strictEqual(await config.requireSecret("scalar").promise(), sentinel);
        } finally {
            delete process.env[modeEnv];
            runtime._setIsDryRun(false);
            runtime.setAllConfig({});
        }
    });

    it("preserves public siblings in mixed configuration", async () => {
        const config = new Config("pkg");
        runtime.setAllConfig({ "pkg:mixed": '{"values":[false,{"__pulumiUnknown":true}]}' }, ["pkg:mixed"]);
        process.env[modeEnv] = "1";
        runtime._setIsDryRun(true);
        try {
            const unknownGetterError = /Configuration 'pkg:mixed' is unknown/;
            assert.throws(() => config.require("mixed"), unknownGetterError);
            assert.throws(() => config.getBoolean("mixed"), unknownGetterError);
            assert.throws(() => config.requireNumber("mixed"), unknownGetterError);
            const scalarViews: (Output<unknown> | undefined)[] = [
                config.requireSecret("mixed", { allowedValues: ["valid"] }),
                config.getSecret("mixed", { minLength: 100 }),
                config.requireSecretNumber("mixed"),
                config.getSecretBoolean("mixed"),
            ];
            for (const value of scalarViews) {
                assert.ok(value);
                assert.strictEqual(await value.isKnown, false);
                assert.strictEqual(await value.isSecret, true);
                let applied = false;
                await value
                    .apply(() => {
                        applied = true;
                    })
                    .promise();
                assert.strictEqual(applied, false);
            }
            const mixed = config.requireObject<{ values: unknown[] }>("mixed");
            assert.strictEqual(mixed.values[0], false);
            assert.ok(isUnknown(mixed.values[1]));
            const secret = config.requireSecretObject<typeof mixed>("mixed");
            assert.strictEqual(await secret.isKnown, false);
            assert.strictEqual(await secret.isSecret, true);
            assert.strictEqual((await secret.promise(true)).values[0], false);
        } finally {
            delete process.env[modeEnv];
            runtime._setIsDryRun(false);
            runtime.setAllConfig({});
        }
    });

    it("works, basically", () => {
        // Set up some config and then read them back as strings.
        runtime.setConfig("pkg:a", "foo");
        runtime.setConfig("pkg:bar", "b");
        runtime.setConfig("pkg:baz", "baz");
        runtime.setConfig("otherpkg:a", "babble");
        runtime.setConfig("otherpkg:nothere", "bazzle");
        const config = new Config("pkg");
        assert.strictEqual("foo", config.get("a"));
        assert.strictEqual("foo", config.require("a"));
        assert.strictEqual("b", config.get("bar"));
        assert.strictEqual("b", config.require("bar"));
        assert.strictEqual("baz", config.get("baz"));
        assert.strictEqual("baz", config.require("baz"));
        assert.strictEqual(undefined, config.get("nothere"));
        assert.throws(() => {
            config.require("missing");
        });
    });
    it("does strongly typed too!", () => {
        // Set up some config and then read them back as typed things.
        runtime.setConfig("pkg:boolf", "false");
        runtime.setConfig("pkg:boolt", "true");
        runtime.setConfig("pkg:num", "42.333");
        runtime.setConfig("pkg:array", '[ 0, false, 2, "foo" ]');
        runtime.setConfig("pkg:struct", '{ "foo": "bar", "mim": [] }');
        const config = new Config("pkg");
        assert.strictEqual(false, config.getBoolean("boolf"));
        assert.strictEqual(false, config.requireBoolean("boolf"));
        assert.strictEqual(true, config.getBoolean("boolt"));
        assert.strictEqual(true, config.requireBoolean("boolt"));
        assert.strictEqual(undefined, config.getBoolean("boolmissing"));
        assert.strictEqual(42.333, config.getNumber("num"));
        assert.strictEqual(42.333, config.requireNumber("num"));
        assert.strictEqual(undefined, config.getNumber("nummissing"));
        assert.deepStrictEqual([0, false, 2, "foo"], config.getObject<any>("array"));
        assert.deepStrictEqual([0, false, 2, "foo"], config.requireObject<any>("array"));
        assert.deepStrictEqual({ foo: "bar", mim: [] }, config.getObject<any>("struct"));
        assert.deepStrictEqual({ foo: "bar", mim: [] }, config.requireObject<any>("struct"));
        assert.strictEqual(undefined, config.getObject<any>("complexmissing"));
        // ensure requireX throws when missing:
        assert.throws(() => {
            config.requireBoolean("missing");
        });
        assert.throws(() => {
            config.requireNumber("missing");
        });
        assert.throws(() => {
            config.requireObject<any>("missing");
        });
        // ensure getX throws when the value is of the wrong type:
        assert.throws(() => {
            config.getBoolean("num");
        });
        assert.throws(() => {
            config.getNumber("boolf");
        });
    });
    it("does enums", () => {
        runtime.setConfig("pkg:color", "orange");
        const config = new Config("pkg");
        assert.strictEqual("orange", config.get("color", { allowedValues: ["purple", "orange", "blue"] }));
        assert.strictEqual(undefined, config.get("missing", { allowedValues: ["purple", "orange", "blue"] }));
        assert.strictEqual("orange", config.require("color", { allowedValues: ["purple", "orange", "blue"] }));
        assert.throws(() => {
            config.get("color", { allowedValues: ["purple", "black", "blue"] });
        });
        assert.throws(() => {
            config.require("color", { allowedValues: ["purple", "black", "blue"] });
        });
        assert.throws(() => {
            config.require("missing", {
                allowedValues: ["purple", "orange", "blue"],
            });
        });
    });
    it("does min/max (strlen)", () => {
        runtime.setConfig("pkg:strlen", "abcdefgh");
        const config = new Config("pkg");
        assert.strictEqual("abcdefgh", config.get("strlen", { minLength: 0, maxLength: 8 }));
        assert.strictEqual("abcdefgh", config.get("strlen", { minLength: 8, maxLength: 8 }));
        assert.strictEqual("abcdefgh", config.get("strlen", { minLength: 0, maxLength: 16 }));
        assert.strictEqual(undefined, config.get("missing", { minLength: 0, maxLength: 8 }));
        assert.strictEqual("abcdefgh", config.require("strlen", { minLength: 0, maxLength: 8 }));
        assert.strictEqual("abcdefgh", config.require("strlen", { minLength: 8, maxLength: 8 }));
        assert.strictEqual("abcdefgh", config.require("strlen", { minLength: 0, maxLength: 16 }));
        assert.throws(() => {
            config.get("strlen", { minLength: 9, maxLength: 16 });
        });
        assert.throws(() => {
            config.get("strlen", { minLength: 0, maxLength: 7 });
        });
        assert.throws(() => {
            config.require("strlen", { minLength: 9, maxLength: 16 });
        });
        assert.throws(() => {
            config.require("strlen", { minLength: 0, maxLength: 7 });
        });
        assert.throws(() => {
            config.require("missing", { minLength: 0, maxLength: 8 });
        });
    });
    it("does pattern matching", () => {
        runtime.setConfig("pkg:pattern", "aBcDeFgH");
        const config = new Config("pkg");
        assert.strictEqual("aBcDeFgH", config.get("pattern", { pattern: /^[a-zA-Z]*$/ }));
        assert.strictEqual("aBcDeFgH", config.get("pattern", { pattern: "^[a-zA-Z]*$" }));
        assert.strictEqual(undefined, config.get("missing", { pattern: /^[a-zA-Z]*$/ }));
        assert.strictEqual("aBcDeFgH", config.require("pattern", { pattern: /^[a-zA-Z]*$/ }));
        assert.strictEqual("aBcDeFgH", config.require("pattern", { pattern: "^[a-zA-Z]*$" }));
        assert.throws(() => {
            config.get("pattern", { pattern: /^[a-z]*$/ });
        }, "bad pattern: get");
        assert.throws(() => {
            config.get("pattern", { pattern: "/^[a-z]*$/" });
        }, "bad pattern (string): get");
        assert.throws(() => {
            config.require("pattern", { pattern: /^[a-z]*$/ });
        }, "bad pattern: require");
        assert.throws(() => {
            config.require("pattern", { pattern: "/^[a-z]*$/" });
        }, "bad pattern (string): require");
        assert.throws(() => {
            config.require("missing", { pattern: /^[a-z]*$/ });
        }, "missing");
    });
    it("does min/max (numbers)", () => {
        runtime.setConfig("pkg:quantity", "8");
        const config = new Config("pkg");
        assert.strictEqual(8, config.getNumber("quantity", { min: 0, max: 8 }));
        assert.strictEqual(8, config.getNumber("quantity", { min: 8, max: 8 }));
        assert.strictEqual(8, config.getNumber("quantity", { min: 0, max: 16 }));
        assert.strictEqual(undefined, config.getNumber("missing", { min: 0, max: 8 }));
        assert.strictEqual(8, config.requireNumber("quantity", { min: 0, max: 8 }));
        assert.strictEqual(8, config.requireNumber("quantity", { min: 8, max: 8 }));
        assert.strictEqual(8, config.requireNumber("quantity", { min: 0, max: 16 }));
        assert.throws(() => {
            config.getNumber("quantity", { min: 9, max: 16 });
        });
        assert.throws(() => {
            config.getNumber("quantity", { min: 0, max: 7 });
        });
        assert.throws(() => {
            config.requireNumber("quantity", { min: 9, max: 16 });
        });
        assert.throws(() => {
            config.requireNumber("quantity", { min: 0, max: 7 });
        });
        assert.throws(() => {
            config.requireNumber("missing", { min: 0, max: 8 });
        });
    });
});
