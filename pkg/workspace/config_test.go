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

package workspace

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pulumi/pulumi/sdk/v3/go/common/resource/config"
	"github.com/pulumi/pulumi/sdk/v3/go/common/workspace"
)

func TestValidateStackConfigValues(t *testing.T) {
	t.Run("No Decrypter Returns Nil", func(t *testing.T) {
		t.Parallel()
		// If decrypter is nil, function should return immediately with no error.
		project := &workspace.Project{Name: "testProject"}
		stackCfg := config.Map{}
		err := validateStackConfigValues("stackA", project, stackCfg, nil, false)
		require.NoError(t, err)
	})

	t.Run("Empty Project With Decrypter Returns Nil", func(t *testing.T) {
		t.Parallel()
		// Non-nil decrypter but no project config entries -> nothing to validate.
		project := &workspace.Project{Name: "testProject"}
		stackCfg := config.Map{}

		err := validateStackConfigValues("stackA", project, stackCfg, config.NopDecrypter, false)
		require.NoError(t, err)
	})

	t.Run("Decrypt Error Is Propagated", func(t *testing.T) {
		t.Parallel()
		// Decrypter returns an error; validateStackConfigValues should return that error.
		project := &workspace.Project{Name: "testProject"}
		stackCfg := config.Map{
			config.MustMakeKey("testProject", "someKey"): config.NewSecureValue("someVal"),
		}
		wantErr := "decrypt failed"
		dec := config.NewErrorCrypter(wantErr)

		err := validateStackConfigValues("stackA", project, stackCfg, dec, false)
		require.Error(t, err) //nolint:forbidigo // pre-existing
		require.Contains(t, err.Error(), wantErr)
	})

	t.Run("Typed Config Validates", func(t *testing.T) {
		t.Parallel()
		intType := "integer"
		stringType := "string"
		boolType := "boolean"
		project := &workspace.Project{
			Name: "testProject",
			Config: map[string]workspace.ProjectConfigType{
				"testInt": {
					Type: &intType,
				},
				"testNested1.float": {
					Type: &intType,
				},
				"testNested2.bool": {
					Type: &boolType,
				},
				"testSecret": {
					Type:   &stringType,
					Secret: true,
				},
			},
		}
		stackCfg := config.Map{
			config.MustMakeKey("testProject", "testInt"):     config.NewTypedValue("1", config.TypeInt),
			config.MustMakeKey("testProject", "testNested1"): config.NewObjectValue("{\"float\":1.0}"),
			config.MustMakeKey("testProject", "testNested2"): config.NewObjectValue("{\"bool\":true}"),
			config.MustMakeKey("testProject", "testSecret"):  config.NewSecureValue("dGVzdFZhbHVl"),
		}

		err := validateStackConfigValues("stackA", project, stackCfg, config.Base64Crypter, false)
		require.NoError(t, err)
	})

	t.Run("Secret Enforced", func(t *testing.T) {
		t.Parallel()
		// When project says config is secret, stack value must be secure.
		projectConfigKey := "proj:secretKey"
		pct := workspace.ProjectConfigType{
			Secret: true,
		}
		// create a non-secure stack value
		stackVal := config.NewValue("plain")
		err := validateStackConfigValue("stack1", projectConfigKey, pct, stackVal, "plain")
		require.Error(t, err) //nolint:forbidigo // pre-existing
		require.Contains(t, err.Error(), "must be encrypted")
	})

	t.Run("Object Unmarshal Error", func(t *testing.T) {
		t.Parallel()
		projectConfigKey := "proj:objKey"
		// object stack value with invalid JSON content should return unmarshal error
		stackVal := config.NewObjectValue("not-a-json")
		pct := workspace.ProjectConfigType{}
		err := validateStackConfigValue("stackX", projectConfigKey, pct, stackVal, "not-a-json")
		require.Error(t, err) //nolint:forbidigo // pre-existing
		// error should be json unmarshal related
		require.Contains(t, err.Error(), "invalid character")
	})

	t.Run("Type Mismatch", func(t *testing.T) {
		t.Parallel()
		// Project config expects a numeric type but the stack value is a non-numeric string.
		projectConfigKey := "proj:typeKey"
		typ := "number"
		pct := workspace.ProjectConfigType{
			Type: &typ,
		}
		// non-numeric stack value
		stackVal := config.NewValue("not-a-number")

		err := validateStackConfigValue("stackX", projectConfigKey, pct, stackVal, "not-a-number")
		require.Error(t, err) //nolint:forbidigo // pre-existing
		require.Contains(t, err.Error(), "must be of type")
	})
}

func TestValidateRedactedStackConfig(t *testing.T) {
	t.Parallel()

	project := &workspace.Project{
		Name: "project",
		Config: map[string]workspace.ProjectConfigType{
			"token": {Type: new("boolean"), Secret: true},
			"list": {
				Type:  new("array"),
				Items: &workspace.ProjectConfigItemsType{Type: "integer"},
			},
			"defaulted": {Type: new("string"), Default: "public"},
			"required":  {Type: new("string")},
		},
	}
	crypter := config.NewErrorCrypter("unexpected cryptographic operation")
	cfg := config.Map{
		config.MustMakeKey("project", "token"): config.NewSecureValue("v1:unreadable"),
		config.MustMakeKey("project", "list"):  config.NewSecureObjectValue(`[1,{"secure":"v2:wrapped:payload"}]`),
	}
	validate := func() error {
		return ValidateRedactedStackConfigAndApplyProjectConfig(t.Context(), "dev", project, cfg, crypter, crypter)
	}
	require.ErrorContains(t, validate(), "missing configuration value 'required'")
	cfg[config.MustMakeKey("project", "required")] = config.NewValue("present")
	require.NoError(t, validate())

	value := cfg[config.MustMakeKey("project", "defaulted")]
	text, err := value.Value(crypter)
	require.NoError(t, err)
	assert.Equal(t, "public", text)
	cfg[config.MustMakeKey("project", "list")] = config.NewSecureObjectValue(`["wrong",{"secure":"v2:wrapped:payload"}]`)
	require.ErrorContains(t, validate(), "must be of type")
	cfg[config.MustMakeKey("project", "list")] = config.NewSecureObjectValue(`[1,{"secure":"v2:wrapped:payload"}]`)
	cfg[config.MustMakeKey("project", "token")] = config.NewValue("true")
	require.ErrorContains(t, validate(), "must be encrypted")
}
