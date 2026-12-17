//go:build windows

package proberuntime

import (
	"fmt"
	"math"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"github.com/fatterdev/relando/pkg/packmanifest"
	"github.com/fatterdev/relando/pkg/supply"
	"golang.org/x/sys/windows"
)

const (
	wbemFlagReturnImmediately = 0x10
	wbemInfinite              = 0xFFFFFFFF
)

var (
	ole32DLL    = windows.NewLazySystemDLL("ole32.dll")
	oleaut32DLL = windows.NewLazySystemDLL("oleaut32.dll")

	procCoCreateInstance  = ole32DLL.NewProc("CoCreateInstance")
	procCoSetProxyBlanket = ole32DLL.NewProc("CoSetProxyBlanket")
	procSysAllocString    = oleaut32DLL.NewProc("SysAllocString")
	procSysFreeString     = oleaut32DLL.NewProc("SysFreeString")
	procVariantClear      = oleaut32DLL.NewProc("VariantClear")
)

var (
	clsidWbemLocator = windows.GUID{
		Data1: 0x4590F811, Data2: 0x1D3A, Data3: 0x11D0,
		Data4: [8]byte{0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24},
	}
	iidIWbemLocator = windows.GUID{
		Data1: 0xDC12A687, Data2: 0x737F, Data3: 0x11CF,
		Data4: [8]byte{0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24},
	}
)

// wmiVariant is a VARIANT-sized buffer. The union is 16 bytes on 64-bit
// Windows; a [16]byte payload keeps the struct large enough on every target.
type wmiVariant struct {
	VT        uint16
	Reserved1 uint16
	Reserved2 uint16
	Reserved3 uint16
	Val       [16]byte
}

func (r *probeRun) wmi() supply.Observation {
	if r.engine.platform() != "windows" {
		return r.fail(supply.ReasonProviderIncompatible, "wmi_query is only supported on windows")
	}
	property, err := packmanifest.WMIProperty(r.probe.Query)
	if err != nil {
		return r.fail(supply.ReasonProbeError, err.Error())
	}
	value, err := wmiQuery(r.probe.Namespace, r.probe.Query, property, probeTimeout(r.probe.Timeout), probeMaxBytes(r.probe.MaxBytes))
	if err != nil {
		return r.fail(supply.ReasonProbeError, err.Error())
	}
	if err := supply.ValidateValue(r.param, value); err != nil {
		return r.fail(supply.ReasonValueInvalid, err.Error())
	}
	return r.ok(value)
}

// wmiQuery executes one fixed WQL query and returns the selected property.
// The implementation uses the native WMI COM interfaces; no shell or
// PowerShell process is involved.
func wmiQuery(namespace, query, property string, timeout time.Duration, maxStringBytes int) (any, error) {
	// COM apartments are thread-affine: keep this goroutine on one OS thread
	// for the whole CoInitializeEx/CoUninitialize pair.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if namespace == "" {
		namespace = `root\cimv2`
	}
	initErr := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED)
	if initErr != nil && initErr != syscall.Errno(1) {
		return nil, fmt.Errorf("CoInitializeEx: %w", initErr)
	}
	if initErr == nil || initErr == syscall.Errno(1) {
		defer windows.CoUninitialize()
	}

	var locator unsafe.Pointer
	hr, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidWbemLocator)),
		0,
		windows.CLSCTX_INPROC_SERVER,
		uintptr(unsafe.Pointer(&iidIWbemLocator)),
		uintptr(unsafe.Pointer(&locator)),
	)
	if hr != 0 || locator == nil {
		return nil, fmt.Errorf("CoCreateInstance(IWbemLocator): 0x%08x", hr)
	}
	defer comRelease(locator)

	namespaceBSTR, err := sysAllocString(namespace)
	if err != nil {
		return nil, err
	}
	defer sysFreeString(namespaceBSTR)

	var service unsafe.Pointer
	hr = comCall(locator, 3,
		namespaceBSTR, 0, 0, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(&service)),
	)
	if hr != 0 || service == nil {
		return nil, fmt.Errorf("IWbemLocator.ConnectServer(%s): 0x%08x", namespace, hr)
	}
	defer comRelease(service)

	// Local WMI returns a proxy whose lazy row fetch fails with
	// WBEM_E_ACCESS_DENIED unless impersonation is set on the namespace proxy.
	const (
		rpcAuthnWinNT          = 10
		rpcAuthnLevelCall      = 3
		rpcImpLevelImpersonate = 3
	)
	hr, _, _ = procCoSetProxyBlanket.Call(
		uintptr(service),
		rpcAuthnWinNT,
		0, // RPC_C_AUTHZ_NONE
		0, // default principal name
		rpcAuthnLevelCall,
		rpcImpLevelImpersonate,
		0,
		0, // EOAC_NONE
	)
	if hr != 0 {
		return nil, fmt.Errorf("CoSetProxyBlanket(IWbemServices): 0x%08x", hr)
	}

	languageBSTR, err := sysAllocString("WQL")
	if err != nil {
		return nil, err
	}
	defer sysFreeString(languageBSTR)
	queryBSTR, err := sysAllocString(query)
	if err != nil {
		return nil, err
	}
	defer sysFreeString(queryBSTR)

	var enumerator unsafe.Pointer
	hr = comCall(service, 20,
		languageBSTR, queryBSTR, wbemFlagReturnImmediately,
		0, uintptr(unsafe.Pointer(&enumerator)),
	)
	if hr != 0 || enumerator == nil {
		return nil, fmt.Errorf("IWbemServices.ExecQuery: 0x%08x", hr)
	}
	defer comRelease(enumerator)

	timeoutMS := uintptr(wbemInfinite)
	if timeout > 0 {
		ms := timeout.Milliseconds()
		if ms < 1 {
			ms = 1
		}
		if ms > 30_000 {
			ms = 30_000
		}
		timeoutMS = uintptr(ms)
	}
	var object unsafe.Pointer
	var returned uint32
	hr = comCall(enumerator, 4,
		timeoutMS, 1,
		uintptr(unsafe.Pointer(&object)), uintptr(unsafe.Pointer(&returned)),
	)
	if hr != 0 && hr != 1 {
		return nil, fmt.Errorf("IEnumWbemClassObject.Next: 0x%08x", hr)
	}
	if returned == 0 || object == nil {
		return nil, fmt.Errorf("WMI query returned no rows")
	}
	defer comRelease(object)

	propertyBSTR, err := sysAllocString(property)
	if err != nil {
		return nil, err
	}
	defer sysFreeString(propertyBSTR)

	// IWbemClassObject vtable: 3 GetQualifierSet, 4 Get, 5 Put, 6 Delete,
	// 7 GetNames, 8 BeginEnumeration, 9 Next, 10 EndEnumeration,
	// 11 GetPropertyQualifierSet, 12 Clone, 13 GetObjectText.
	var variant wmiVariant
	hr = comCall(object, 4,
		propertyBSTR, 0, uintptr(unsafe.Pointer(&variant)), 0, 0,
	)
	if hr != 0 {
		return nil, fmt.Errorf("IWbemClassObject.Get(%s): 0x%08x", property, hr)
	}
	defer procVariantClear.Call(uintptr(unsafe.Pointer(&variant)))
	return wmiVariantValue(&variant, maxStringBytes)
}

// comCall invokes one COM vtable entry. The object pointer is the implicit
// "this" argument; the vtable is the first pointer-sized word at *object.
func comCall(object unsafe.Pointer, index int, args ...uintptr) uintptr {
	vtable := *(*unsafe.Pointer)(object)
	fn := *(*uintptr)(unsafe.Add(vtable, uintptr(index)*unsafe.Sizeof(uintptr(0))))
	callArgs := make([]uintptr, 0, len(args)+1)
	callArgs = append(callArgs, uintptr(object))
	callArgs = append(callArgs, args...)
	hr, _, _ := syscall.SyscallN(fn, callArgs...)
	return hr
}

func comRelease(object unsafe.Pointer) {
	if object != nil {
		comCall(object, 2) // IUnknown.Release
	}
}

func sysAllocString(value string) (uintptr, error) {
	if value == "" {
		return 0, nil
	}
	ptr, err := windows.UTF16PtrFromString(value)
	if err != nil {
		return 0, err
	}
	result, _, _ := procSysAllocString.Call(uintptr(unsafe.Pointer(ptr)))
	if result == 0 {
		return 0, fmt.Errorf("SysAllocString failed")
	}
	return result, nil
}

func sysFreeString(value uintptr) {
	if value != 0 {
		procSysFreeString.Call(value)
	}
}

func wmiVariantValue(v *wmiVariant, maxStringBytes int) (any, error) {
	switch v.VT {
	case 0, 1: // VT_EMPTY, VT_NULL
		return nil, fmt.Errorf("WMI value is null")
	case 2: // VT_I2
		return int64(*(*int16)(unsafe.Pointer(&v.Val[0]))), nil
	case 3: // VT_I4
		return int64(*(*int32)(unsafe.Pointer(&v.Val[0]))), nil
	case 8: // VT_BSTR
		ptr := *(*unsafe.Pointer)(unsafe.Pointer(&v.Val[0]))
		if ptr == nil {
			return nil, fmt.Errorf("WMI value is a null BSTR")
		}
		length := *(*uint32)(unsafe.Add(ptr, -4))
		if maxStringBytes > 0 && int(length) > maxStringBytes {
			return nil, fmt.Errorf("WMI string is %d bytes, cap %d", length, maxStringBytes)
		}
		return windows.UTF16PtrToString((*uint16)(ptr)), nil
	case 11: // VT_BOOL
		return *(*int16)(unsafe.Pointer(&v.Val[0])) != 0, nil
	case 17: // VT_UI1
		return int64(*(*uint8)(unsafe.Pointer(&v.Val[0]))), nil
	case 18: // VT_UI2
		return int64(*(*uint16)(unsafe.Pointer(&v.Val[0]))), nil
	case 19: // VT_UI4
		return int64(*(*uint32)(unsafe.Pointer(&v.Val[0]))), nil
	case 20: // VT_I8
		return *(*int64)(unsafe.Pointer(&v.Val[0])), nil
	case 21: // VT_UI8
		value := *(*uint64)(unsafe.Pointer(&v.Val[0]))
		if value > math.MaxInt64 {
			return nil, fmt.Errorf("WMI value %d exceeds int64", value)
		}
		return int64(value), nil
	default:
		return nil, fmt.Errorf("WMI variant type %d is not supported", v.VT)
	}
}
