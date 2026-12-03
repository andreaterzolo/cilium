// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package alignchecker

import (
	"testing"

	"github.com/cilium/cilium/pkg/defaults"
	"github.com/cilium/cilium/pkg/testutils"
)

func TestCheckStructAlignments(t *testing.T) {
	f := "../../../bpf/" + defaults.AlignCheckerName
	testutils.SkipIfFileMissing(t, f)
	if err := CheckStructAlignments(defaults.AlignCheckerName); err != nil {
		t.Fatal(err)
	}
}
