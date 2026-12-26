// `derive classes` through the verb: the line it prints, and every
// refusal by name with its exit code. The vocabulary is a stranger's:
// classes this org does not have, declared in its own policy.

package derivecmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/monumental-archive/stele/internal/cli/command"
)

func classesPolicy(t *testing.T) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "policy.json")
	doc := `{
	  "issuer": "https://token.example.com",
	  "trust": {"provenance": {"signerWorkflow": "acme/signer/.github/workflows/sign.yml"}},
	  "evidence": {
	    "sbomSuffix": ".spdx.json", "checksums": "SHA256SUMS",
	    "umbrellaBundle": "attestations.intoto.jsonl", "manifestAsset": "evidence-manifest.json",
	    "classes": {
	      "firmware": {"bundles": ["attestations-firmware.intoto.jsonl"], "declares": [
	        {"kind": "instead", "when": "signing-key", "class": "firmware-signed", "output": "signed-class"}
	      ]},
	      "firmware-signed": {"bundles": ["attestations-firmware.intoto.jsonl"], "requestable": false},
	      "helm-chart": {"bundles": ["attestations-charts.intoto.jsonl"]}
	    }
	  }
	}`

	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

func TestDeriveClasses(t *testing.T) {
	policy := classesPolicy(t)

	for _, tt := range []struct {
		name  string
		extra []string
		want  string
	}{
		{"nothing given", nil, "classes=helm-chart,firmware\nsigned-class=\n"},
		{
			"an input given, the class declared in place",
			[]string{"--given", "signing-key=keys/fw=1.pem"},
			"classes=helm-chart,firmware-signed\nsigned-class=firmware-signed\n",
		},
		{
			"an input given empty is not given",
			[]string{"--given", "signing-key="},
			"classes=helm-chart,firmware\nsigned-class=\n",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := newDeriveTestEnv(t).ran(t, append(
				[]string{"derive", "classes", "--policy", policy, "--classes", "helm-chart, firmware"}, tt.extra...,
			))
			if got.Code != command.ExitOK || got.Stdout != tt.want {
				t.Fatalf("%+v, want exit %d and %q", got, command.ExitOK, tt.want)
			}

			if !strings.Contains(got.Stderr, "the evidence declares helm-chart,") {
				t.Errorf("stderr = %q, want the declaration said", got.Stderr)
			}
		})
	}
}

func TestDeriveClassesRefusals(t *testing.T) {
	policy := classesPolicy(t)

	for _, tt := range []struct {
		name string
		args []string
		code int
		says string
	}{
		{
			name: "no policy",
			args: []string{"derive", "classes", "--classes", "firmware"},
			code: command.ExitUsage,
			says: "--policy is required",
		},
		{
			name: "an unknown flag",
			args: []string{"derive", "classes", "--conjure"},
			code: command.ExitUsage,
			says: "flag provided but not defined",
		},
		{
			name: "a policy that is not there",
			args: []string{"derive", "classes", "--policy", filepath.Join(t.TempDir(), "absent.json"), "--classes", "x"},
			code: command.ExitRefused,
			says: "derive classes: reading the policy (--policy): open ",
		},
		{
			name: "an empty request",
			args: []string{"derive", "classes", "--policy", policy},
			code: command.ExitRefused,
			says: "no classes requested — a release that builds nothing is not a release",
		},
		{
			name: "an empty element",
			args: []string{"derive", "classes", "--policy", policy, "--classes", "firmware,,helm-chart"},
			code: command.ExitRefused,
			says: "requested class 2 of 3 is empty",
		},
		{
			name: "a --given that is not name=value",
			args: []string{"derive", "classes", "--policy", policy, "--classes", "firmware", "--given", "signing-key"},
			code: command.ExitUsage,
			says: `--given "signing-key" is not name=value`,
		},
		{
			name: "a --given named twice",
			args: []string{
				"derive", "classes", "--policy", policy, "--classes", "firmware",
				"--given", "signing-key=", "--given", "signing-key=k",
			},
			code: command.ExitUsage,
			says: "--given signing-key is named twice",
		},
		{
			name: "an input given for a class not requested",
			args: []string{
				"derive", "classes", "--policy", policy, "--classes", "helm-chart", "--given", "signing-key=k",
			},
			code: command.ExitRefused,
			says: "signing-key is declared but firmware is not among the classes — it would build nothing",
		},
		{
			name: "a class only ever derived",
			args: []string{"derive", "classes", "--policy", policy, "--classes", "firmware-signed"},
			code: command.ExitRefused,
			says: `class "firmware-signed" is not requestable`,
		},
		{
			name: "an unknown class",
			args: []string{"derive", "classes", "--policy", policy, "--classes", "firmware,go-binary"},
			code: command.ExitRefused,
			says: `unknown class requested: "go-binary" is not declared in evidence.classes`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := newDeriveTestEnv(t).ran(t, tt.args)
			if got.Code != tt.code || !strings.Contains(got.Stderr, tt.says) || got.Stdout != "" {
				t.Errorf("%+v, want exit %d saying %q and nothing printed", got, tt.code, tt.says)
			}
		})
	}
}

func TestDeriveClassesOutputFailures(t *testing.T) {
	e := newDeriveTestEnv(t)
	e.sweep(t, []string{"derive", "classes", "--policy", classesPolicy(t), "--classes", "firmware"})
	e.sweep(t, []string{"derive", "classes"})
}
