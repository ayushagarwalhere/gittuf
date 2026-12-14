// Copyright The gittuf Authors
// SPDX-License-Identifier: Apache-2.0

package tui

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gittuf/gittuf/experimental/gittuf"
	"github.com/gittuf/gittuf/internal/policy"
	artifacts "github.com/gittuf/gittuf/internal/testartifacts"
	"github.com/gittuf/gittuf/internal/tuf"
	tufv02 "github.com/gittuf/gittuf/internal/tuf/v02"
	"github.com/gittuf/gittuf/pkg/gitinterface"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateStagedDiffModifiedPrincipalKeys(t *testing.T) {
	tmpDir := t.TempDir()
	t.Chdir(tmpDir)

	gitinterface.CreateTestGitRepository(t, tmpDir, false)

	keyPath := filepath.Join(tmpDir, "test-key")
	require.NoError(t, os.WriteFile(keyPath, artifacts.SSHED25519Private, 0o600))
	require.NoError(t, os.WriteFile(keyPath+".pub", artifacts.SSHED25519PublicSSH, 0o600))
	otherKeyPath := filepath.Join(tmpDir, "other-key.pub")
	require.NoError(t, os.WriteFile(otherKeyPath, artifacts.SSHRSAPublicSSH, 0o600))

	repo, err := gittuf.LoadRepository(".")
	require.NoError(t, err)
	signer, err := gittuf.LoadSigner(repo, keyPath)
	require.NoError(t, err)

	loadKey := func(path string) *tufv02.Key {
		t.Helper()
		key, err := gittuf.LoadPublicKey(repo, path)
		require.NoError(t, err)
		return key.(*tufv02.Key)
	}
	key := loadKey(keyPath + ".pub")
	otherKey := loadKey(otherKeyPath)

	newPerson := func(keys ...*tufv02.Key) *tufv02.Person {
		publicKeys := map[string]*tufv02.Key{}
		for _, k := range keys {
			publicKeys[k.KeyID] = k
		}
		return &tufv02.Person{PersonID: "jane.doe@example.com", PublicKeys: publicKeys}
	}

	ctx := t.Context()
	require.NoError(t, repo.InitializeRoot(ctx, signer, false))
	require.NoError(t, repo.AddTopLevelTargetsKey(ctx, signer, key, false))
	require.NoError(t, repo.InitializeTargets(ctx, signer, policy.TargetsRoleName, false))
	require.NoError(t, repo.AddPrincipalToTargets(ctx, signer, policy.TargetsRoleName, []tuf.Principal{newPerson(key)}, false))
	require.NoError(t, repo.StagePolicy(ctx, "", true, false))
	require.NoError(t, repo.ApplyPolicy(ctx, "", true, false))

	// Only the person's keys change in policy-staging, so no principal is
	// added or removed.
	require.NoError(t, repo.AddPrincipalToTargets(ctx, signer, policy.TargetsRoleName, []tuf.Principal{newPerson(key, otherKey)}, false))

	m := initialModel(ctx, &options{policyName: policy.TargetsRoleName, targetRef: "policy"})
	diff := m.generateStagedDiff()

	assert.Contains(t, diff, "Staged Principals:")
	assert.Contains(t, diff, "~ Principal: jane.doe@example.com")
	assert.Contains(t, diff, "- keys: "+key.KeyID)
	assert.Contains(t, diff, "+ keys: "+principalKeyIDs(newPerson(key, otherKey)))
}

func TestPrincipalKeyIDs(t *testing.T) {
	a := &tufv02.Key{KeyID: "a"}
	b := &tufv02.Key{KeyID: "b"}

	person := &tufv02.Person{PublicKeys: map[string]*tufv02.Key{"b": b, "a": a}}
	assert.Equal(t, "a, b", principalKeyIDs(person))

	assert.Empty(t, principalKeyIDs(&tufv02.Person{}))
}
