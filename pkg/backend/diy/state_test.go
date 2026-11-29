// Copyright 2026, Pulumi Corporation.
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

package diy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gocloud.dev/blob"

	"github.com/pulumi/pulumi/pkg/v3/backend"
	"github.com/pulumi/pulumi/pkg/v3/resource/stack"
	"github.com/pulumi/pulumi/pkg/v3/secrets"
	"github.com/pulumi/pulumi/sdk/v3/go/common/apitype"
	"github.com/pulumi/pulumi/sdk/v3/go/common/encoding"
	"github.com/pulumi/pulumi/sdk/v3/go/common/env"
	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	"github.com/pulumi/pulumi/sdk/v3/go/common/resource/config"
	"github.com/pulumi/pulumi/sdk/v3/go/common/testing/diagtest"
	"github.com/pulumi/pulumi/sdk/v3/go/common/workspace"
)

// spyBucket wraps a real Bucket and counts I/O operations.
type spyBucket struct {
	inner Bucket

	mu          sync.Mutex
	existsCalls int
	copyCalls   int
	deleteCalls int
	writeCalls  int
}

// cancelingWriteBucket cancels the write context instead of writing the selected key.
type cancelingWriteBucket struct {
	Bucket

	targetKey string
	cancel    context.CancelFunc

	mu        sync.Mutex
	attempted bool
}

func (b *cancelingWriteBucket) WriteAll(
	ctx context.Context, key string, p []byte, opts *blob.WriterOptions,
) error {
	if key != b.targetKey {
		return b.Bucket.WriteAll(ctx, key, p, opts)
	}

	b.mu.Lock()
	b.attempted = true
	b.mu.Unlock()
	b.cancel()
	return ctx.Err()
}

func (b *cancelingWriteBucket) attemptedWrite() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.attempted
}

func (s *spyBucket) Exists(ctx context.Context, key string) (bool, error) {
	s.mu.Lock()
	s.existsCalls++
	s.mu.Unlock()
	return s.inner.Exists(ctx, key)
}

func (s *spyBucket) Copy(ctx context.Context, dstKey, srcKey string, opts *blob.CopyOptions) error {
	s.mu.Lock()
	s.copyCalls++
	s.mu.Unlock()
	return s.inner.Copy(ctx, dstKey, srcKey, opts)
}

func (s *spyBucket) Delete(ctx context.Context, key string) error {
	s.mu.Lock()
	s.deleteCalls++
	s.mu.Unlock()
	return s.inner.Delete(ctx, key)
}

func (s *spyBucket) WriteAll(ctx context.Context, key string, p []byte, opts *blob.WriterOptions) error {
	s.mu.Lock()
	s.writeCalls++
	s.mu.Unlock()
	return s.inner.WriteAll(ctx, key, p, opts)
}

func (s *spyBucket) List(opts *blob.ListOptions) *blob.ListIterator {
	return s.inner.List(opts)
}

func (s *spyBucket) SignedURL(ctx context.Context, key string, opts *blob.SignedURLOptions) (string, error) {
	return s.inner.SignedURL(ctx, key, opts)
}

func (s *spyBucket) ReadAll(ctx context.Context, key string) ([]byte, error) {
	return s.inner.ReadAll(ctx, key)
}

// TestSaveCheckpointBucketOps verifies that saveCheckpoint makes the minimum
// number of bucket operations needed, avoiding unnecessary Exists/Copy/Delete
// calls that add latency on remote backends like S3.
func TestSaveCheckpointBucketOps(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string

		// The compression mode the backend is configured with.
		compression encoding.Compression
		// The compression of the file that already exists on disk
		// (empty string = no file exists).
		existingCompression encoding.Compression
		// Whether to create an existing stack file before the test.
		createExisting bool

		// Expected number of Exists calls during saveCheckpoint.
		// Each Exists call is an S3 HEAD request.
		wantExistsCalls int
	}{
		{
			name:            "no compression, file exists, same format",
			compression:     encoding.CompressionNone,
			createExisting:  true,
			wantExistsCalls: 1, // just backup the current file
		},
		{
			name:                "gzip compression, file exists, same format",
			compression:         encoding.CompressionGzip,
			existingCompression: encoding.CompressionGzip,
			createExisting:      true,
			wantExistsCalls:     1, // just backup the current file
		},
		{
			name:                "zstd compression, file exists, same format",
			compression:         encoding.CompressionZstd,
			existingCompression: encoding.CompressionZstd,
			createExisting:      true,
			wantExistsCalls:     1, // just backup the current file
		},
		{
			name:            "no compression, no existing file (first save)",
			compression:     encoding.CompressionNone,
			createExisting:  false,
			wantExistsCalls: 1, // tries to backup, finds nothing
		},
		{
			name:                "switching from none to gzip",
			compression:         encoding.CompressionGzip,
			existingCompression: encoding.CompressionNone,
			createExisting:      true,
			wantExistsCalls:     2, // backup new gzip (not found) + cleanup old plain
		},
		{
			name:                "switching from gzip to none",
			compression:         encoding.CompressionNone,
			existingCompression: encoding.CompressionGzip,
			createExisting:      true,
			wantExistsCalls:     2, // backup new plain (not found) + cleanup old gzip
		},
		{
			name:                "switching from none to zstd",
			compression:         encoding.CompressionZstd,
			existingCompression: encoding.CompressionNone,
			createExisting:      true,
			wantExistsCalls:     2, // backup new zstd (not found) + cleanup old plain
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stateDir := t.TempDir()
			ctx := t.Context()

			// Create the backend with the existing compression first (to create the file),
			// then switch to the target compression.
			existingStore := env.MapStore{}
			switch tt.existingCompression {
			case encoding.CompressionNone:
				// default, no env vars needed
			case encoding.CompressionGzip:
				existingStore[env.DIYBackendGzip.Var().Name()] = "true"
			case encoding.CompressionZstd:
				existingStore[env.DIYBackendZstd.Var().Name()] = "true"
			}

			project := &workspace.Project{Name: "testproj"}
			b, err := newDIYBackend(
				ctx, diagtest.LogSink(t),
				"file://"+filepath.ToSlash(stateDir),
				project,
				&diyBackendOptions{Env: env.NewEnv(existingStore)},
			)
			require.NoError(t, err)

			ref, err := b.ParseStackReference("test-stack")
			require.NoError(t, err)

			if tt.createExisting {
				_, err = b.CreateStack(ctx, ref, "", nil, nil)
				require.NoError(t, err)
			}

			// Now create the backend with the target compression and wrap the
			// bucket to count operations.
			targetStore := env.MapStore{}
			switch tt.compression {
			case encoding.CompressionNone:
				// default, no env vars needed
			case encoding.CompressionGzip:
				targetStore[env.DIYBackendGzip.Var().Name()] = "true"
			case encoding.CompressionZstd:
				targetStore[env.DIYBackendZstd.Var().Name()] = "true"
			}

			b, err = newDIYBackend(
				ctx, diagtest.LogSink(t),
				"file://"+filepath.ToSlash(stateDir),
				project,
				&diyBackendOptions{Env: env.NewEnv(targetStore)},
			)
			require.NoError(t, err)

			diyRef := ref.(*diyBackendReference)

			// Get or create a checkpoint to save.
			chk, _, _, _ := b.getCheckpoint(ctx, diyRef)
			if chk == nil {
				chk = &apitype.CheckpointV3{}
			}
			vchk := &apitype.VersionedCheckpoint{
				Version:    3,
				Checkpoint: mustMarshalCheckpoint(t, chk),
			}

			// Set up the spy after getCheckpoint so we only count
			// Exists calls made by saveCheckpoint itself.
			spy := &spyBucket{inner: b.bucket}
			b.bucket = spy

			_, _, err = b.saveCheckpoint(ctx, diyRef, vchk)
			require.NoError(t, err)

			assert.Equal(t, tt.wantExistsCalls, spy.existsCalls,
				"expected %d Exists calls (S3 HEAD requests), got %d",
				tt.wantExistsCalls, spy.existsCalls)
		})
	}
}

// TestSaveCheckpointPreservesActiveCheckpointOnCompressionTransitionFailure verifies that a failed
// write to a new compression variant does not make the existing stack unavailable.
func TestSaveCheckpointPreservesActiveCheckpointOnCompressionTransitionFailure(t *testing.T) {
	t.Parallel()

	stateDir := t.TempDir()
	ctx := t.Context()
	project := &workspace.Project{Name: "testproj"}

	// Create the existing checkpoint without compression.
	b, err := newDIYBackend(
		ctx, diagtest.LogSink(t),
		"file://"+filepath.ToSlash(stateDir),
		project,
		&diyBackendOptions{Env: env.NewEnv(env.MapStore{})},
	)
	require.NoError(t, err)

	ref, err := b.ParseStackReference("transition-failure")
	require.NoError(t, err)
	_, err = b.CreateStack(ctx, ref, "", nil, nil)
	require.NoError(t, err)

	// Reopen the backend with gzip enabled so the next save changes the active key.
	b, err = newDIYBackend(
		ctx, diagtest.LogSink(t),
		"file://"+filepath.ToSlash(stateDir),
		project,
		&diyBackendOptions{Env: env.NewEnv(env.MapStore{
			env.DIYBackendGzip.Var().Name(): "true",
		})},
	)
	require.NoError(t, err)

	ref, err = b.ParseStackReference("transition-failure")
	require.NoError(t, err)
	diyRef := ref.(*diyBackendReference)

	stackBefore, err := b.GetStack(ctx, ref)
	require.NoError(t, err)
	require.NotNil(t, stackBefore)
	namesBefore, _, err := b.ListStackNames(ctx, backend.ListStackNamesFilter{}, nil)
	require.NoError(t, err)
	require.Len(t, namesBefore, 1)

	checkpointBefore, version, features, err := b.getCheckpoint(ctx, diyRef)
	require.NoError(t, err)
	versionedCheckpoint, err := marshalVersionedCheckpoint(version, features, checkpointBefore)
	require.NoError(t, err)

	innerBucket := b.bucket
	oldPath := b.stackPath(ctx, diyRef)
	oldBytes, err := innerBucket.ReadAll(ctx, oldPath)
	require.NoError(t, err)
	targetPath := oldPath + encoding.GZIPExt

	// Cancel on the target write so retry termination is immediate and deterministic.
	writeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	failingBucket := &cancelingWriteBucket{
		Bucket:    innerBucket,
		targetKey: targetPath,
		cancel:    cancel,
	}
	b.bucket = failingBucket

	backupFile, _, saveErr := b.saveCheckpoint(writeCtx, diyRef, versionedCheckpoint)
	assert.ErrorIs(t, saveErr, context.Canceled)
	assert.Equal(t, oldPath+".bak", backupFile)
	assert.True(t, failingBucket.attemptedWrite())

	oldBytesAfter, err := innerBucket.ReadAll(ctx, oldPath)
	require.NoError(t, err)
	assert.Equal(t, oldBytes, oldBytesAfter)

	targetExists, err := innerBucket.Exists(ctx, targetPath)
	require.NoError(t, err)
	assert.False(t, targetExists)

	stackAfter, err := b.GetStack(ctx, ref)
	require.NoError(t, err)
	require.NotNil(t, stackAfter)

	namesAfter, _, err := b.ListStackNames(ctx, backend.ListStackNamesFilter{}, nil)
	require.NoError(t, err)
	require.Len(t, namesAfter, 1)

	checkpointAfter, _, _, err := b.getCheckpoint(ctx, diyRef)
	require.NoError(t, err)
	assert.Equal(t, checkpointBefore, checkpointAfter)
}

// TestSaveCheckpointTransitionCleansUpOldFile verifies that when switching
// compression formats, the old format file is removed.
func TestSaveCheckpointTransitionCleansUpOldFile(t *testing.T) {
	t.Parallel()

	stateDir := t.TempDir()
	ctx := t.Context()
	project := &workspace.Project{Name: "testproj"}

	stackPath := filepath.Join(stateDir, ".pulumi", "stacks", "testproj", "cleanup-test.json")
	stackPathGzip := stackPath + encoding.GZIPExt
	stackPathZstd := stackPath + encoding.ZSTDExt

	newBackend := func(store env.MapStore) *diyBackend {
		t.Helper()
		b, err := newDIYBackend(
			ctx, diagtest.LogSink(t),
			"file://"+filepath.ToSlash(stateDir),
			project,
			&diyBackendOptions{Env: env.NewEnv(store)},
		)
		require.NoError(t, err)
		return b
	}

	// Create a stack with no compression.
	b := newBackend(env.MapStore{})
	ref, err := b.ParseStackReference("cleanup-test")
	require.NoError(t, err)
	_, err = b.CreateStack(ctx, ref, "", nil, nil)
	require.NoError(t, err)
	assert.FileExists(t, stackPath)

	// Switch to gzip. Old plain file should be cleaned up.
	b = newBackend(env.MapStore{env.DIYBackendGzip.Var().Name(): "true"})
	s, err := b.GetStack(ctx, ref)
	require.NoError(t, err)
	require.NotNil(t, s)
	deployment, err := b.ExportDeployment(ctx, s)
	require.NoError(t, err)
	err = b.ImportDeployment(ctx, s, deployment)
	require.NoError(t, err)
	assert.NoFileExists(t, stackPath, "plain file should be removed after switching to gzip")
	assert.FileExists(t, stackPathGzip)
	assert.NoFileExists(t, stackPathZstd)

	// Switch to zstd. Old gzip file should be cleaned up.
	b = newBackend(env.MapStore{env.DIYBackendZstd.Var().Name(): "true"})
	s, err = b.GetStack(ctx, ref)
	require.NoError(t, err)
	require.NotNil(t, s)
	deployment, err = b.ExportDeployment(ctx, s)
	require.NoError(t, err)
	err = b.ImportDeployment(ctx, s, deployment)
	require.NoError(t, err)
	assert.NoFileExists(t, stackPath)
	assert.NoFileExists(t, stackPathGzip, "gzip file should be removed after switching to zstd")
	assert.FileExists(t, stackPathZstd)

	// Switch back to none. Old zstd file should be cleaned up.
	b = newBackend(env.MapStore{})
	s, err = b.GetStack(ctx, ref)
	require.NoError(t, err)
	require.NotNil(t, s)
	deployment, err = b.ExportDeployment(ctx, s)
	require.NoError(t, err)
	err = b.ImportDeployment(ctx, s, deployment)
	require.NoError(t, err)
	assert.FileExists(t, stackPath)
	assert.NoFileExists(t, stackPathGzip)
	assert.NoFileExists(t, stackPathZstd, "zstd file should be removed after switching to none")
}

func mustMarshalCheckpoint(t *testing.T, chk *apitype.CheckpointV3) []byte {
	t.Helper()
	b, err := encoding.JSON.Marshal(chk)
	require.NoError(t, err)
	return b
}

func TestNoDecryptPreviewEmptyStore(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	proj := &workspace.Project{Name: "project"}
	url := FilePathPrefix + filepath.ToSlash(dir)
	_, err := NewPreviewBackend(t.Context(), diagtest.LogSink(t), url, proj)
	require.ErrorContains(t, err, "Legacy DIY state is no longer supported")
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Empty(t, entries)

	missingPath := filepath.Join(dir, "missing-backend")
	_, err = NewPreviewBackend(t.Context(), diagtest.LogSink(t),
		FilePathPrefix+filepath.ToSlash(missingPath)+"?create_dir=true", proj)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.NoDirExists(t, missingPath)
}

func TestNoDecryptPreviewRejectsLegacyStore(t *testing.T) {
	t.Parallel()
	for _, metadata := range []string{"absent", "version-0"} {
		t.Run(metadata, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := filepath.Join(dir, ".pulumi", "stacks", "legacy.json")
			require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
			require.NoError(t, os.WriteFile(path, []byte(`{"version":3,"checkpoint":{"stack":"legacy"}}`), 0o600))
			if metadata == "version-0" {
				require.NoError(t, os.WriteFile(filepath.Join(dir, pulumiMetaPath), []byte("version: 0\n"), 0o600))
			}
			files := func() map[string][]byte {
				result := map[string][]byte{}
				require.NoError(t, filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
					if err != nil {
						return err
					}
					if entry.IsDir() {
						result[path] = nil
						return nil
					}
					result[path], err = os.ReadFile(path)
					return err
				}))
				return result
			}
			before := files()
			proj := &workspace.Project{Name: "project"}
			url := FilePathPrefix + filepath.ToSlash(dir)
			_, ordinaryErr := New(t.Context(), diagtest.LogSink(t), url, proj)
			require.ErrorContains(t, ordinaryErr, "Legacy DIY state is no longer supported")
			_, err := NewPreviewBackend(t.Context(), diagtest.LogSink(t), url, proj)
			require.EqualError(t, err, ordinaryErr.Error())
			assert.Equal(t, before, files())
		})
	}
}

func TestNoDecryptPreviewState(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	proj := &workspace.Project{Name: "project"}
	dir := t.TempDir()
	url := FilePathPrefix + filepath.ToSlash(dir)
	ordinary, err := New(ctx, diagtest.LogSink(t), url, proj)
	require.NoError(t, err)
	writer := ordinary.(*diyBackend)

	encrypted := &apitype.SecretV1{Sig: resource.SecretSig, Ciphertext: "v2:wrapped:state-ciphertext"}
	inline := &apitype.SecretV1{Sig: resource.SecretSig, Plaintext: `"inline-state-plaintext"`}
	root := apitype.ResourceV3{
		Type: resource.RootStackType,
		URN:  resource.DefaultRootStackURN("target", "project"),
		Outputs: map[string]any{
			"public":   "v2:public",
			"nested":   []any{inline, map[string]any{"public": true, "secret": encrypted}},
			"unmarked": "unmarked-state-plaintext",
		},
		AdditionalSecretOutputs: []resource.PropertyKey{"unmarked"},
	}
	child := apitype.ResourceV3{
		Type:               "pkg:index:Component",
		URN:                resource.NewURN("target", "project", resource.RootStackType, "pkg:index:Component", "child"),
		Parent:             root.URN,
		Inputs:             map[string]any{"secret": encrypted},
		Protect:            true,
		ReplacementTrigger: inline,
	}
	pending := child
	pending.URN = resource.NewURN("target", "project", resource.RootStackType, "pkg:index:Component", "pending")
	deployment := &apitype.DeploymentV3{
		Resources:         []apitype.ResourceV3{root, child},
		PendingOperations: []apitype.OperationV2{{Type: apitype.OperationTypeCreating, Resource: pending}},
		SecretsProviders:  &apitype.SecretsProvidersV1{Type: "spy", State: json.RawMessage(`{}`)},
	}
	ref, err := ordinary.ParseStackReference("target")
	require.NoError(t, err)
	path := writer.stackPath(ctx, ref.(*diyBackendReference))
	write := func() []byte {
		checkpoint, err := stack.DeploymentV3ToCheckpoint("target", deployment, 3, nil)
		require.NoError(t, err)
		data, err := json.Marshal(checkpoint)
		require.NoError(t, err)
		require.NoError(t, writer.bucket.WriteAll(ctx, path, data, nil))
		return data
	}
	original := write()
	metadata, err := writer.bucket.ReadAll(ctx, pulumiMetaPath)
	require.NoError(t, err)

	reader, err := NewPreviewBackend(ctx, diagtest.LogSink(t), url, proj)
	require.NoError(t, err)
	ref, err = reader.ParseStackReference("target")
	require.NoError(t, err)
	target, err := reader.GetStack(ctx, ref)
	require.NoError(t, err)
	require.NotNil(t, target)
	loadedManagers := 0
	provider := (&secrets.MockProvider{}).Add("spy", func(json.RawMessage) (secrets.Manager, error) {
		loadedManagers++
		return &secrets.MockSecretsManager{
			DecrypterF: func() config.Decrypter {
				return &secrets.MockDecrypter{DecryptValueF: func(string) string { return `"ordinary-cleartext"` }}
			},
		}, nil
	})
	snapshot, err := target.Snapshot(ctx, provider)
	require.NoError(t, err)
	require.Len(t, snapshot.Resources, 2)
	assert.Nil(t, snapshot.SecretsManager)
	assert.True(t, snapshot.Resources[1].Protect)
	assert.Equal(t, root.URN, snapshot.Resources[1].Parent)
	assert.True(t, snapshot.Resources[1].Inputs["secret"].SecretValue().Element.IsComputed())
	assert.True(t, snapshot.Resources[1].ReplacementTrigger.Secret())
	assert.True(t, snapshot.Resources[1].ReplacementTrigger.HasComputed())
	require.Len(t, snapshot.PendingOperations, 1)
	assert.True(t, snapshot.PendingOperations[0].Resource.Inputs["secret"].SecretValue().Element.IsComputed())

	client := backend.NewBackendClient(reader, provider)
	outputs, err := client.GetStackOutputs(ctx, "organization/project/target", nil)
	require.NoError(t, err)
	assert.Equal(t, "v2:public", outputs.Get("public").AsString())
	assert.False(t, outputs.Get("public").Secret())
	assert.True(t, outputs.Get("unmarked").Secret())
	assert.True(t, outputs.Get("unmarked").HasComputed())
	nested := outputs.Get("nested").AsArray()
	assert.True(t, nested.Get(0).HasSecrets())
	assert.True(t, nested.Get(0).HasComputed())
	assert.True(t, nested.Get(1).AsMap().Get("public").AsBool())
	assert.True(t, nested.Get(1).AsMap().Get("secret").HasComputed())
	resourceOutputs, err := client.GetStackResourceOutputs(ctx, "organization/project/target")
	require.NoError(t, err)
	assert.True(t, resourceOutputs.Get(string(root.URN)).AsMap().Get("outputs").AsMap().Get("unmarked").HasComputed())
	assert.Zero(t, loadedManagers)

	ordinaryRef, err := ordinary.ParseStackReference("target")
	require.NoError(t, err)
	ordinaryTarget, err := ordinary.GetStack(ctx, ordinaryRef)
	require.NoError(t, err)
	ordinarySnapshot, err := ordinaryTarget.Snapshot(ctx, provider)
	require.NoError(t, err)
	value := ordinarySnapshot.Resources[1].Inputs["secret"].SecretValue().Element
	assert.Equal(t, "ordinary-cleartext", value.StringValue())
	assert.Equal(t, 1, loadedManagers)

	got, err := writer.bucket.ReadAll(ctx, path)
	require.NoError(t, err)
	assert.Equal(t, original, got)
	got, err = writer.bucket.ReadAll(ctx, pulumiMetaPath)
	require.NoError(t, err)
	assert.Equal(t, metadata, got)
	assert.ErrorIs(t, reader.(*diyBackend).bucket.WriteAll(ctx, path, nil, nil), errReadOnlyBucket)

	deployment.Resources[1].RefreshBeforeUpdate = true
	write()
	_, err = reader.(*diyBackend).getTarget(ctx, provider, ref.(*diyBackendReference), nil, nil)
	require.ErrorContains(t, err, "RefreshBeforeUpdate")
	deployment.Resources[1].RefreshBeforeUpdate = false
	deployment.Manifest.Magic = "invalid"
	write()
	_, err = reader.(*diyBackend).getSnapshot(ctx, provider, ref.(*diyBackendReference))
	require.ErrorContains(t, err, "snapshot integrity failure")

	deployment.Manifest.Magic = ""
	deployment.Resources[0].Outputs["unmarked"] = map[string]any{
		"nested": []any{map[string]any{
			resource.SigKey: resource.SecretSig,
			"ciphertext":    "malformed-ciphertext-sentinel",
			"plaintext":     "malformed-plaintext-sentinel",
		}},
	}
	write()
	const malformed = "malformed secret value: exactly one of `ciphertext` or `plaintext` must be supplied"
	_, err = reader.(*diyBackend).getSnapshot(ctx, provider, ref.(*diyBackendReference))
	require.EqualError(t, err, malformed)
	_, err = client.GetStackOutputs(ctx, "organization/project/target", func(error) error {
		t.Error("malformed state should not invoke the decryption error handler")
		return nil
	})
	require.EqualError(t, err, malformed)
	assert.Equal(t, 1, loadedManagers)
}
