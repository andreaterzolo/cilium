// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package cmd

import (
	"github.com/spf13/cobra"

	"github.com/cilium/cilium/pkg/command"
)

var bpfTemplateListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List BPF template objects.",
	Run: func(cmd *cobra.Command, args []string) {
		Fatalf("BPF template listing is no longer supported: datapath objects are embedded in the agent binary")
	},
}

func init() {
	BPFTemplateCmd.AddCommand(bpfTemplateListCmd)
	command.AddOutputOption(bpfTemplateListCmd)
}
