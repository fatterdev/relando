//go:build windows

package proberuntime

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	versionDLL                  = windows.NewLazySystemDLL("version.dll")
	procGetFileVersionInfoSizeW = versionDLL.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfoW     = versionDLL.NewProc("GetFileVersionInfoW")
	procVerQueryValueW          = versionDLL.NewProc("VerQueryValueW")
)

type fixedFileInfo struct {
	Signature     uint32
	StrucVersion  uint32
	FileVersionMS uint32
	FileVersionLS uint32
	ProductMS     uint32
	ProductLS     uint32
	FileFlagsMask uint32
	FileFlags     uint32
	FileOS        uint32
	FileType      uint32
	FileSubtype   uint32
	FileDateMS    uint32
	FileDateLS    uint32
}

const fixedFileInfoSignature = 0xFEEF04BD

// fileVersion reads the VS_FIXEDFILEINFO file version from a PE image.
func fileVersion(path string) (string, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", fmt.Errorf("file version path: %w", err)
	}
	var handle uint32
	size, _, callErr := procGetFileVersionInfoSizeW.Call(uintptr(unsafe.Pointer(pathPtr)), uintptr(unsafe.Pointer(&handle)))
	if size == 0 {
		return "", fmt.Errorf("file version %q: %v", path, callErr)
	}
	data := make([]byte, size)
	ok, _, callErr := procGetFileVersionInfoW.Call(
		uintptr(unsafe.Pointer(pathPtr)), uintptr(handle), uintptr(size), uintptr(unsafe.Pointer(&data[0])),
	)
	if ok == 0 {
		return "", fmt.Errorf("file version %q: %v", path, callErr)
	}
	root, err := windows.UTF16PtrFromString(`\`)
	if err != nil {
		return "", err
	}
	var info unsafe.Pointer
	var infoLen uint32
	ok, _, callErr = procVerQueryValueW.Call(
		uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(root)),
		uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&infoLen)),
	)
	if ok == 0 || info == nil || infoLen < uint32(unsafe.Sizeof(fixedFileInfo{})) {
		return "", fmt.Errorf("file version %q has no VS_FIXEDFILEINFO: %v", path, callErr)
	}
	fixed := (*fixedFileInfo)(info)
	if fixed.Signature != fixedFileInfoSignature {
		return "", fmt.Errorf("file version %q has an invalid VS_FIXEDFILEINFO signature", path)
	}
	return fmt.Sprintf("%d.%d.%d.%d",
		fixed.FileVersionMS>>16, fixed.FileVersionMS&0xffff,
		fixed.FileVersionLS>>16, fixed.FileVersionLS&0xffff,
	), nil
}
