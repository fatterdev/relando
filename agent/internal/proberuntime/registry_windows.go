//go:build windows

package proberuntime

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"

	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/supply"
	"golang.org/x/sys/windows/registry"
)

func (r *probeRun) registry() supply.Observation {
	if r.engine.platform() != "windows" {
		return r.fail(supply.ReasonProviderIncompatible, "registry_read is only supported on windows")
	}
	value, err := readRegistryValue(r.probe)
	if err != nil {
		return r.fail(supply.ReasonProbeError, err.Error())
	}
	if err := supply.ValidateValue(r.param, value); err != nil {
		return r.fail(supply.ReasonValueInvalid, err.Error())
	}
	return r.ok(value)
}

func readRegistryValue(probe packmanifest.Probe) (any, error) {
	var hive registry.Key
	switch strings.ToUpper(strings.TrimSpace(probe.Hive)) {
	case "HKLM":
		hive = registry.LOCAL_MACHINE
	case "HKCU":
		hive = registry.CURRENT_USER
	default:
		return nil, fmt.Errorf("registry hive %q is not supported", probe.Hive)
	}
	access := uint32(registry.READ)
	switch strings.TrimSpace(probe.View) {
	case "32":
		access |= registry.WOW64_32KEY
	case "64":
		access |= registry.WOW64_64KEY
	}
	key, err := registry.OpenKey(hive, probe.Key, access)
	if err != nil {
		return nil, fmt.Errorf("open registry %s\\%s: %w", probe.Hive, probe.Key, err)
	}
	defer key.Close()
	name := probe.Value
	size, valueType, err := key.GetValue(name, nil)
	if err != nil {
		return nil, fmt.Errorf("read registry %s\\%s\\%s: %w", probe.Hive, probe.Key, name, err)
	}
	maxBytes := probeMaxBytes(probe.MaxBytes)
	if size > maxBytes {
		return nil, fmt.Errorf("registry value %s\\%s\\%s is %d bytes, cap %d", probe.Hive, probe.Key, name, size, maxBytes)
	}
	buf := make([]byte, size)
	size, valueType, err = key.GetValue(name, buf)
	if err != nil {
		return nil, fmt.Errorf("read registry %s\\%s\\%s: %w", probe.Hive, probe.Key, name, err)
	}
	buf = buf[:size]
	switch valueType {
	case registry.SZ, registry.EXPAND_SZ:
		return decodeRegistryString(buf), nil
	case registry.DWORD:
		if len(buf) < 4 {
			return nil, fmt.Errorf("registry DWORD %s\\%s\\%s is truncated", probe.Hive, probe.Key, name)
		}
		return int64(binary.LittleEndian.Uint32(buf)), nil
	case registry.QWORD:
		if len(buf) < 8 {
			return nil, fmt.Errorf("registry QWORD %s\\%s\\%s is truncated", probe.Hive, probe.Key, name)
		}
		value := binary.LittleEndian.Uint64(buf)
		if value > uint64(^uint64(0)>>1) {
			return nil, fmt.Errorf("registry QWORD %s\\%s\\%s exceeds int64", probe.Hive, probe.Key, name)
		}
		return int64(value), nil
	default:
		return nil, fmt.Errorf("registry value type %d is not supported (want string, dword, qword)", valueType)
	}
}

func decodeRegistryString(buf []byte) string {
	if len(buf)%2 != 0 {
		buf = buf[:len(buf)-1]
	}
	words := make([]uint16, 0, len(buf)/2)
	for i := 0; i+1 < len(buf); i += 2 {
		words = append(words, binary.LittleEndian.Uint16(buf[i:i+2]))
	}
	for len(words) > 0 && words[len(words)-1] == 0 {
		words = words[:len(words)-1]
	}
	return string(utf16.Decode(words))
}
