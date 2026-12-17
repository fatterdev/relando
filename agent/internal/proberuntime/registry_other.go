//go:build !windows

package proberuntime

import "github.com/fatterdev/relando/pkg/supply"

func (r *probeRun) registry() supply.Observation {
	return r.fail(supply.ReasonProviderIncompatible, "registry_read is only supported on windows")
}
