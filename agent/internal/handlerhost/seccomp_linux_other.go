//go:build linux && !amd64 && !arm64

package handlerhost

// seccompSpec reports that this Linux architecture has no vetted denylist.
// The full sandbox fails closed (D6: unsupported Linux platforms have no OS
// sandbox and high-risk/unsigned invocations are refused).
func seccompSpec() (uint32, []uint32, bool) { return 0, nil, false }
