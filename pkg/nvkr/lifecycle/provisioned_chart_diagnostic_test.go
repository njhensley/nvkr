// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package lifecycle

import (
	"slices"
	"testing"
)

type chartDiagnostic struct {
	directory, output, component, managerImage string
}

func TestProvisionedChartDiagnosticCompiles(t *testing.T) {
	t.Chdir("../../..")
	for _, tc := range []chartDiagnostic{
		{
			directory: "provisioned-provider-chart", output: "provisioned-provider-chart",
			component: "cluster-api-provider-provisioned-chart", managerImage: "cluster-api-provider-provisioned",
		},
		{directory: "seed-postgresql-chart", output: "seed-postgresql", component: "seed-postgresql-chart"},
	} {
		t.Run(tc.directory, func(t *testing.T) {
			checkChartDiagnostic(t, tc)
		})
	}
}

func checkChartDiagnostic(t *testing.T, tc chartDiagnostic) {
	t.Helper()
	path := "testdata/" + tc.directory + "/definition.yaml"
	for _, arch := range []string{"amd64", "arm64"} {
		t.Run(arch, func(t *testing.T) {
			def, err := LoadDefinition(t.Context(), path)
			if err != nil {
				t.Fatal(err)
			}
			if arch == "arm64" {
				for i := range def.InternalTools {
					def.InternalTools[i].Platform = "linux/arm64"
				}
				for i := range def.Outputs {
					def.Outputs[i].Platform = "linux/arm64"
				}
			}
			envPath := "docs/examples/nvke-tutorial/environment-local-" + arch + ".yaml"
			env, err := LoadEnvironment(t.Context(), envPath)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := Compile(t.Context(), path, def, envPath, env, "test")
			if err != nil {
				t.Fatal(err)
			}
			outputs := plan.LifecycleOutputs
			if tc.managerImage != "" {
				if len(outputs) != 2 || outputs[0].Name != tc.managerImage ||
					!slices.Equal(outputs[0].Components, []string{tc.managerImage}) {
					t.Fatalf("unexpected provider selection: %+v", outputs)
				}
				outputs = outputs[1:]
			}
			if len(outputs) != 1 || outputs[0].Name != tc.output ||
				!slices.Equal(outputs[0].Components, []string{tc.component}) {
				t.Fatalf("unexpected chart selection: %+v", outputs)
			}
			for _, node := range plan.Graph.Nodes {
				if node.ID != "package/"+tc.output {
					continue
				}
				if tc.managerImage == "" {
					if node.HelmImage != nil {
						t.Fatalf("unexpected image binding for %s: %+v", tc.output, node.HelmImage)
					}
					return
				}
				if node.HelmImage == nil || node.HelmImage.Chart != "." {
					t.Fatalf("missing root chart image binding for %s", tc.output)
				}
				manager := node.HelmImage.Images["manager"]
				if len(node.HelmImage.Images) != 1 ||
					manager.From != "package/"+tc.managerImage ||
					manager.Values.Digest != "manager.image.digest" {
					t.Fatalf("unexpected manager image binding: %+v", node.HelmImage)
				}
				return
			}
			t.Fatalf("no package node for %s in the diagnostic Plan", tc.output)
		})
	}
}
