// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"github.com/spf13/cobra"

	"github.com/cilium/cilium/pkg/command"
)

var bpfShaGetCmd = &cobra.Command{
	Use:     "get <sha>",
	Aliases: []string{"describe"},
	Short:   "Get datapath SHA header",
	Run: func(cmd *cobra.Command, args []string) {
		Fatalf("BPF template inspection is no longer supported: datapath objects are embedded in the agent binary")
	},
}

func init() {
	BPFTemplateCmd.AddCommand(bpfShaGetCmd)
	command.AddOutputOption(bpfShaGetCmd)
}
