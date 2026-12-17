//go:build !windows

package proberuntime

import "github.com/fatterdev/relando/pkg/supply"

func (r *probeRun) wmi() supply.Observation {
	return r.fail(supply.ReasonProviderIncompatible, "wmi_query is only supported on windows")
}
