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

package deploy

import (
	"encoding/json"
	"fmt"

	"github.com/pulumi/pulumi/sdk/v3/go/common/resource/config"
	"github.com/pulumi/pulumi/sdk/v3/go/common/tokens"
	"github.com/pulumi/pulumi/sdk/v3/go/property"
)

// Target represents information about a deployment target.
type Target struct {
	Name         tokens.StackName  // the target stack name.
	Organization tokens.Name       // the target organization name (if any).
	Config       config.Map        // optional configuration key/value pairs.
	Decrypter    config.Decrypter  // decrypter for secret configuration values.
	Snapshot     *Snapshot         // the last snapshot deployed to the target.
	Tags         map[string]string // tags for the current stack.
	// PreviewNoDecrypt exposes unknown values for secret configuration during a dry run.
	PreviewNoDecrypt bool
}

// redactedScalarConfigMarker is the root scalar envelope understood by the Node.js SDK
// in dry runs and only for keys marked as secret. Objects use the SDK's nested marker.
const redactedScalarConfigMarker = "\x00pulumi:no-decrypt:v1\x00"

func configWithUnknownSecrets(v any) any {
	switch v := v.(type) {
	case []any:
		for i, item := range v {
			v[i] = configWithUnknownSecrets(item)
		}
	case map[string]any:
		for key, item := range v {
			v[key] = configWithUnknownSecrets(item)
		}
	default:
		if v == property.Computed {
			return map[string]bool{"__pulumiUnknown": true}
		}
	}
	return v
}

// ProgramConfig returns the string-encoded configuration supplied to plugins.
func (t *Target) ProgramConfig() (map[config.Key]string, error) {
	if !t.PreviewNoDecrypt {
		return t.Config.Decrypt(t.Decrypter)
	}
	result := make(map[config.Key]string, len(t.Config))
	for key, value := range t.Config {
		if !value.Secure() {
			text, err := value.Value(t.Decrypter)
			if err != nil {
				return nil, err
			}
			result[key] = text
			continue
		}
		if !value.Object() {
			result[key] = redactedScalarConfigMarker
			continue
		}
		obj, err := value.ToObjectWithUnknownSecrets()
		if err != nil {
			return nil, fmt.Errorf("reading secure configuration key %q", key)
		}
		encoded, err := json.Marshal(configWithUnknownSecrets(obj))
		if err != nil {
			return nil, fmt.Errorf("encoding secure configuration key %q", key)
		}
		result[key] = string(encoded)
	}
	return result, nil
}

const (
	// The package name for the NodeJS dynamic provider.
	nodejsDynamicProviderPackage = "pulumi-nodejs"
	// The package name for the Python dynamic provider.
	pythonDynamicProviderPackage = "pulumi-python"
)

// Returns true if the given package refers to a dynamic provider.
func isDynamicProvider(pkg tokens.Package) bool {
	return pkg == tokens.Package(nodejsDynamicProviderPackage) || pkg == tokens.Package(pythonDynamicProviderPackage)
}

// GetPackageConfig returns the set of configuration parameters for the indicated package, if any.
func (t *Target) GetPackageConfig(pkg tokens.Package) (property.Map, error) {
	if t == nil {
		return property.Map{}, nil
	}

	result := make(map[string]property.Value)
	for k, c := range t.Config {
		// For dynamic providers, we always pass the full configuration.
		if !isDynamicProvider(pkg) && tokens.Package(k.Namespace()) != pkg {
			continue
		}

		var value property.Value
		if t.PreviewNoDecrypt && c.Secure() {
			value = property.New(property.Computed).WithSecret(true)
		} else {
			text, err := c.Value(t.Decrypter)
			if err != nil {
				return property.Map{}, err
			}
			value = property.New(text).WithSecret(c.Secure())
		}
		if isDynamicProvider(pkg) {
			// For dynamic providers, we want to maintain the namespace.
			result[k.String()] = value
		} else {
			result[k.Name()] = value
		}
	}
	return property.NewMap(result), nil
}
