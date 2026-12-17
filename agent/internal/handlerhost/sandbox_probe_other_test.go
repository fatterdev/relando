//go:build linux && !amd64 && !arm64

package handlerhost

// sandboxProbeSyscalls is empty on a Linux architecture without a vetted
// seccomp table; the full-sandbox tests skip.
func sandboxProbeSyscalls() []sandboxProbeCall { return nil }
