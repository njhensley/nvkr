// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package factory

import (
	"testing"

	"github.com/dsx-ai-factory/nvkr/pkg/nvkr/catalog"
	authored "github.com/dsx-ai-factory/nvkr/pkg/nvkr/definition"
	"github.com/dsx-ai-factory/nvkr/pkg/nvkr/material"
	"github.com/dsx-ai-factory/nvkr/pkg/nvkr/pipeline"
)

// Exercise the combined files, runtime and inventory compiler interfaces.
func TestRuntimeInventoryComposition(t *testing.T) {
	for _, platform := range []string{"linux/amd64", "linux/arm64"} {
		t.Run(platform, func(t *testing.T) {
			definition, environment, stack := inventoryProducerInputs(t, platform)
			_, _, producers := pinnedToolFactoryInputs(t, nil)
			runtime := producers.Catalog.Components["consumer"]
			runtime.Platforms = []string{platform}
			runtime.Materials = nil
			runtime.OutputType, runtime.ArtifactPath = "oci-image", "out/runtime.tar"
			stack.Catalog.Components["runtime"] = runtime
			recipe := producers.Catalog.Components["recipe"]
			recipe.Platforms = []string{platform}
			pin := *recipe.ToolExecutable
			pin.Platform = platform
			recipe.ToolExecutable = &pin
			recipe.ToolchainImage, recipe.ToolchainTool = "", "runtime"
			recipe.Materials = map[string]string{"inventory.yaml": "inventory"}
			recipe.ToolArgs = []string{"recipe", "--inventory", `{{.Material "inventory.yaml"}}`, "--data", `{{.File "config.yaml"}}`, "--output", "{{.Output}}/recipe.yaml"}
			data := []byte("kind: test\n")
			recipe.Files = []material.FileTree{{Path: "config.yaml", Entries: []material.FileEntry{{Path: "config.yaml", Mode: 0644, Size: int64(len(data)), Data: data, Digest: pipeline.FileDigest(data)}}}}
			stack.Catalog.Components["recipe"] = recipe
			bundle := recipe
			bundle.Files = nil
			bundle.OutputType, bundle.ArtifactPath = "oci-layout", ""
			bundle.Materials = map[string]string{"recipe.yaml": "recipe"}
			bundle.ToolArgs = []string{"bundle", "--recipe", `{{.Material "recipe.yaml"}}`, "--deployer", "flux", "--output", "oci-layout:{{.Output}}"}
			stack.Catalog.Components["bundle"] = bundle
			definition.Outputs[1].Components = []string{"bundle", "inventory", "recipe"}
			definition.InternalTools = []authored.InternalTool{{Name: "runtime", Platform: platform, Format: authored.OutputOCI, Components: []string{"runtime"}, Result: "runtime"}}
			stack, err := catalog.ApplyStack(stack.Catalog)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := Compile(t.Context(), definition, environment, stack, "test")
			if err != nil {
				t.Fatal(err)
			}
			if err := plan.Validate(); err != nil {
				t.Fatal(err)
			}
			node := planNode(plan, "inventory/build-recipe")
			if !containsString(node.Inputs, "artifact/inventory/inventory") || !containsString(node.InternalTools, "runtime") {
				t.Fatalf("recipe lost inventory or runtime dependencies: %+v", node)
			}
			_, instruction, err := plan.producerInstruction(node)
			if err != nil {
				t.Fatal(err)
			}
			if instruction.ToolchainProducer == nil || len(instruction.Files) != 1 {
				t.Fatal("recipe lost its runtime identity or captured files")
			}
		})
	}
}
