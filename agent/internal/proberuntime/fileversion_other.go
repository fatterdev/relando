//go:build !windows

package proberuntime

import "fmt"

func fileVersion(string) (string, error) {
	return "", fmt.Errorf("the PE version selector is only supported on windows")
}
