//go:build windows

package handlerhost

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows AppContainer containment for the subprocess handler host (sandbox
// design 2026-11-10 §4, D1/D5/D6):
//
//   - one stable per-user, per-build profile (relando-handler-host-<build>)
//     created lazily and kept for the Agent lifetime; no capabilities, so no
//     network and no user-file access;
//   - the signed child is copied into the AppContainer folder, hashed on
//     every launch, and the copy is started (the installed binary ACL is never
//     mutated);
//   - the three stdio pipes get a low mandatory label with NO_WRITE_UP so the
//     low-integrity child can write and the medium-integrity parent can read
//     down;
//   - STARTUPINFOEX carries PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES plus
//     PROC_THREAD_ATTRIBUTE_HANDLE_LIST (only the three stdio handles), and
//     CreateProcessW runs with EXTENDED_STARTUPINFO_PRESENT |
//     CREATE_UNICODE_ENVIRONMENT;
//   - the existing job object still owns the memory cap, single active
//     process, and kill-on-close; the CreateProcessW process handle is kept
//     for the post-exit peak-working-set query.
//
// Every failure is a named fail-closed setup error. A required route never
// falls back; only a signed low/medium-risk invocation with
// AGENT_HANDLER_SANDBOX=auto may downgrade (handled by platformLimits).

const (
	// procThreadAttributeSecurityCapabilities is
	// PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES (winbase.h).
	procThreadAttributeSecurityCapabilities = 0x00020009

	// hresultAlreadyExists is HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS), which
	// CreateAppContainerProfile returns when the profile already exists.
	hresultAlreadyExists = 0x800700B7
	// hresultNotFound is HRESULT_FROM_WIN32(ERROR_NOT_FOUND), returned by
	// DeleteAppContainerProfile when the profile is already gone.
	hresultNotFound = 0x80070490

	// minAppContainerBuild is Windows 10 1809 / Server 2019 (D6).
	minAppContainerBuild = 17763

	// lowIntegrityPipeSDDL is the low mandatory label (S-1-16-4096) with
	// NO_WRITE_UP plus an explicit DACL: SYSTEM and the object owner get full
	// access. The label is applied when the pipe is created; CreatePipe
	// handles do not carry WRITE_OWNER, so a post-creation SetSecurityInfo
	// cannot set the label (and DuplicateHandle cannot elevate the handle).
	// The creation-time SACL is equivalent and avoids the extra access.
	lowIntegrityPipeSDDL = "D:(A;;GA;;;SY)(A;;GA;;;OW)S:(ML;;NW;;;LW)"
)

var (
	userenv                       = windows.NewLazySystemDLL("userenv.dll")
	procCreateAppContainerProfile = userenv.NewProc("CreateAppContainerProfile")
	procDeriveAppContainerSid     = userenv.NewProc("DeriveAppContainerSidFromAppContainerName")
	procDeleteAppContainerProfile = userenv.NewProc("DeleteAppContainerProfile")
	procGetAppContainerFolderPath = userenv.NewProc("GetAppContainerFolderPath")

	procConvertSidToStringSidW = advapi32.NewProc("ConvertSidToStringSidW")

	lowLabelOnce sync.Once
	lowLabelSD   *windows.SECURITY_DESCRIPTOR
	lowLabelErr  error
)

// securityCapabilities mirrors SECURITY_CAPABILITIES. No capabilities are
// granted in v1 (no internetClient, privateNetworkClientServer, or
// documentsLibrary); broker capability calls stay in the parent.
type securityCapabilities struct {
	AppContainerSid *windows.SID
	Capabilities    *windows.SIDAndAttributes
	CapabilityCount uint32
	Reserved        uint32
}

// appContainerProfile is the process-lifetime AppContainer identity and the
// per-build binary cache directory.
type appContainerProfile struct {
	name      string
	sid       *windows.SID
	sidString string
	folder    string
	binDir    string
}

var (
	appContainerMu    sync.Mutex
	appContainerProf  *appContainerProfile
	appContainerErr   error
	appContainerTried bool
)

// loadAppContainerProfile creates (or derives) the per-build profile lazily
// and caches it for the Agent lifetime. A failure is cached too: a host that
// cannot create the profile must fail closed consistently, not retry per
// invocation.
func loadAppContainerProfile() (*appContainerProfile, error) {
	appContainerMu.Lock()
	defer appContainerMu.Unlock()
	if !appContainerTried {
		appContainerTried = true
		appContainerProf, appContainerErr = createAppContainerProfile()
	}
	return appContainerProf, appContainerErr
}

// RemoveAppContainerProfile deletes the per-build AppContainer profile and
// resets the cached identity. It is the uninstall/cleanup helper; the Agent
// never calls it during normal operation. A missing profile is not an error.
func RemoveAppContainerProfile() error {
	appContainerMu.Lock()
	defer appContainerMu.Unlock()
	if appContainerProf != nil && appContainerProf.sid != nil {
		windows.FreeSid(appContainerProf.sid)
	}
	appContainerProf = nil
	appContainerErr = nil
	appContainerTried = false
	name := appContainerProfileName()
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return fmt.Errorf("appcontainer profile name %q: %w", name, err)
	}
	r1, _, _ := procDeleteAppContainerProfile.Call(uintptr(unsafe.Pointer(namePtr)))
	runtime.KeepAlive(namePtr)
	if hr := uint32(r1); hr == hresultNotFound {
		return nil
	} else if int32(hr) < 0 {
		return fmt.Errorf("DeleteAppContainerProfile(%s): HRESULT 0x%08x", name, hr)
	}
	return nil
}

// appContainerProfileName returns the stable per-build profile name. The build
// id is hashed so the name stays short and within the AppContainer limit even
// when BuildID is a full VCS revision.
func appContainerProfileName() string {
	sum := sha256.Sum256([]byte(BuildID()))
	return "relando-handler-host-" + hex.EncodeToString(sum[:6])
}

func createAppContainerProfile() (*appContainerProfile, error) {
	if err := checkAppContainerSupport(); err != nil {
		return nil, err
	}
	name := appContainerProfileName()
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("appcontainer profile name %q: %w", name, err)
	}
	descPtr, err := windows.UTF16PtrFromString("Relando handler host sandbox")
	if err != nil {
		return nil, err
	}
	var sid *windows.SID
	r1, _, _ := procCreateAppContainerProfile.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(descPtr)),
		0, // no capabilities: no network, no user libraries
		0,
		uintptr(unsafe.Pointer(&sid)),
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(descPtr)
	hr := uint32(r1)
	switch {
	case hr == hresultAlreadyExists:
		r1, _, _ = procDeriveAppContainerSid.Call(
			uintptr(unsafe.Pointer(namePtr)),
			uintptr(unsafe.Pointer(&sid)),
		)
		if hr := uint32(r1); int32(hr) < 0 {
			return nil, fmt.Errorf("DeriveAppContainerSidFromAppContainerName(%s): HRESULT 0x%08x", name, hr)
		}
	case int32(hr) < 0:
		return nil, fmt.Errorf("CreateAppContainerProfile(%s): HRESULT 0x%08x", name, hr)
	}
	if sid == nil {
		return nil, fmt.Errorf("appcontainer profile %s returned no SID", name)
	}
	cleanupSID := true
	defer func() {
		if cleanupSID {
			windows.FreeSid(sid)
		}
	}()

	sidString, err := sidToString(sid)
	if err != nil {
		return nil, fmt.Errorf("appcontainer profile %s: %w", name, err)
	}
	folder, err := appContainerFolderPath(sidString)
	if err != nil {
		return nil, fmt.Errorf("appcontainer folder for %s: %w", sidString, err)
	}
	binDir := filepath.Join(folder, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return nil, fmt.Errorf("create appcontainer binary cache %s: %w", binDir, err)
	}
	cleanupSID = false
	return &appContainerProfile{
		name:      name,
		sid:       sid,
		sidString: sidString,
		folder:    folder,
		binDir:    binDir,
	}, nil
}

// checkAppContainerSupport enforces D6: Windows 10 1809+ / Windows 11
// (Server 2019+ equivalent). Older builds fail closed.
func checkAppContainerSupport() error {
	info := windows.RtlGetVersion()
	if info.MajorVersion < 10 || (info.MajorVersion == 10 && info.BuildNumber < minAppContainerBuild) {
		return fmt.Errorf("AppContainer requires Windows 10 1809+ (build %d) or Windows 11, got %d.%d build %d",
			minAppContainerBuild, info.MajorVersion, info.MinorVersion, info.BuildNumber)
	}
	return nil
}

// sidToString converts a SID to its string form (S-1-...). The returned
// string is copied before the Win32 allocation is freed.
func sidToString(sid *windows.SID) (string, error) {
	var strPtr *uint16
	r1, _, e1 := procConvertSidToStringSidW.Call(
		uintptr(unsafe.Pointer(sid)),
		uintptr(unsafe.Pointer(&strPtr)),
	)
	if r1 == 0 {
		return "", fmt.Errorf("ConvertSidToStringSid: %w", e1)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(strPtr)))
	return windows.UTF16PtrToString(strPtr), nil
}

// appContainerFolderPath returns the AppContainer-writable folder for the
// string SID.
func appContainerFolderPath(sidString string) (string, error) {
	sidPtr, err := windows.UTF16PtrFromString(sidString)
	if err != nil {
		return "", err
	}
	var folderPtr *uint16
	r1, _, _ := procGetAppContainerFolderPath.Call(
		uintptr(unsafe.Pointer(sidPtr)),
		uintptr(unsafe.Pointer(&folderPtr)),
	)
	runtime.KeepAlive(sidPtr)
	if hr := uint32(r1); int32(hr) < 0 {
		return "", fmt.Errorf("GetAppContainerFolderPath(%s): HRESULT 0x%08x", sidString, hr)
	}
	if folderPtr == nil {
		return "", fmt.Errorf("GetAppContainerFolderPath(%s) returned no path", sidString)
	}
	defer windows.CoTaskMemFree(unsafe.Pointer(folderPtr))
	folder := filepath.Clean(windows.UTF16PtrToString(folderPtr))
	if folder == "" || folder == "." {
		return "", fmt.Errorf("GetAppContainerFolderPath(%s) returned an empty path", sidString)
	}
	return folder, nil
}

// prepareBinary copies src into the AppContainer folder and verifies its
// SHA-256 on every launch. The destination is cached per source hash, so a
// rebuilt child gets a fresh copy while an unchanged one is reused. The
// installed binary and its ACL are never touched.
func (p *appContainerProfile) prepareBinary(src string) (string, error) {
	abs, err := filepath.Abs(src)
	if err != nil {
		return "", fmt.Errorf("resolve child binary %q: %w", src, err)
	}
	sum, err := hashFile(abs)
	if err != nil {
		return "", fmt.Errorf("hash child binary %q: %w", abs, err)
	}
	dst := filepath.Join(p.binDir, "relando-handler-host-"+sum[:16]+".exe")
	if cached, err := hashFile(dst); err == nil && cached == sum {
		return dst, nil
	}

	tmp, err := os.CreateTemp(p.binDir, ".handler-host-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create appcontainer binary copy in %s: %w", p.binDir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	srcFile, err := os.Open(abs)
	if err != nil {
		cleanup()
		return "", fmt.Errorf("open child binary %q: %w", abs, err)
	}
	hasher := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(tmp, hasher), srcFile)
	_ = srcFile.Close()
	if copyErr != nil {
		cleanup()
		return "", fmt.Errorf("copy child binary %q: %w", abs, copyErr)
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); got != sum {
		cleanup()
		return "", fmt.Errorf("child binary %q changed while copying (hash %s, want %s)", abs, got, sum)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return "", fmt.Errorf("sync child binary copy: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("close child binary copy: %w", err)
	}
	if err := os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("install child binary copy %s: %w", dst, err)
	}
	if got, err := hashFile(dst); err != nil || got != sum {
		return "", fmt.Errorf("verify child binary copy %s: hash %s, want %s (%v)", dst, got, sum, err)
	}
	return dst, nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// lowIntegrityPipeDescriptor returns the cached security descriptor applied at
// pipe creation: a low mandatory label (S-1-16-4096) with NO_WRITE_UP plus an
// explicit DACL for SYSTEM and the object owner. It is process-lifetime state
// and must not be freed.
func lowIntegrityPipeDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	lowLabelOnce.Do(func() {
		lowLabelSD, lowLabelErr = windows.SecurityDescriptorFromString(lowIntegrityPipeSDDL)
	})
	return lowLabelSD, lowLabelErr
}

// newLabeledPipe creates one anonymous pipe whose object carries the low
// mandatory label with NO_WRITE_UP. The label is applied through the
// creation-time security descriptor: CreatePipe returns handles without
// WRITE_OWNER, so a post-creation SetSecurityInfo (or DuplicateHandle with
// WRITE_OWNER) is rejected with access denied. The medium-integrity parent can
// read/write down; the low-integrity child can read/write at its own level.
// The parent-side handle is not inheritable.
func newLabeledPipe(childIsRead bool) (parent, child windows.Handle, err error) {
	sd, err := lowIntegrityPipeDescriptor()
	if err != nil {
		return 0, 0, fmt.Errorf("low mandatory-label descriptor: %w", err)
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      1,
	}
	var read, write windows.Handle
	if err := windows.CreatePipe(&read, &write, &sa, 0); err != nil {
		return 0, 0, fmt.Errorf("CreatePipe: %w", err)
	}
	parent, child = write, read
	if !childIsRead {
		parent, child = read, write
	}
	cleanup := func() {
		windows.CloseHandle(read)
		windows.CloseHandle(write)
	}
	if err := windows.SetHandleInformation(parent, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		cleanup()
		return 0, 0, fmt.Errorf("clear parent pipe inheritance: %w", err)
	}
	return parent, child, nil
}

// environmentBlock renders the child environment as a UTF-16 block with the
// required double NUL terminator.
func environmentBlock(env []string) ([]uint16, error) {
	block := make([]uint16, 0, len(env)*8)
	for _, kv := range env {
		if kv == "" {
			continue
		}
		u, err := windows.UTF16FromString(kv)
		if err != nil {
			return nil, fmt.Errorf("child environment %q: %w", kv, err)
		}
		block = append(block, u...)
	}
	// UTF16FromString terminates every entry; one more NUL closes the block.
	block = append(block, 0)
	if len(block) == 1 {
		block = append(block, 0)
	}
	return block, nil
}

// startAppContainer launches cmd inside the AppContainer. It owns the stdio
// pipes, the attribute list, and CreateProcessW; on success the returned
// childStdio holds the parent ends and l.process holds the process handle.
func (l *platformLimits) startAppContainer(cmd *exec.Cmd, env []string) (childStdio, error) {
	if l.ac == nil {
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer: no profile")
	}
	binaryPath, err := l.ac.prepareBinary(cmd.Path)
	if err != nil {
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer binary: %w", err)
	}

	stdinParent, stdinChild, err := newLabeledPipe(true)
	if err != nil {
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer stdin pipe: %w", err)
	}
	stdoutParent, stdoutChild, err := newLabeledPipe(false)
	if err != nil {
		windows.CloseHandle(stdinParent)
		windows.CloseHandle(stdinChild)
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer stdout pipe: %w", err)
	}
	stderrParent, stderrChild, err := newLabeledPipe(false)
	if err != nil {
		windows.CloseHandle(stdinParent)
		windows.CloseHandle(stdinChild)
		windows.CloseHandle(stdoutParent)
		windows.CloseHandle(stdoutChild)
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer stderr pipe: %w", err)
	}
	closeChildren := func() {
		windows.CloseHandle(stdinChild)
		windows.CloseHandle(stdoutChild)
		windows.CloseHandle(stderrChild)
	}
	closeAll := func() {
		closeChildren()
		windows.CloseHandle(stdinParent)
		windows.CloseHandle(stdoutParent)
		windows.CloseHandle(stderrParent)
	}

	attrs, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		closeAll()
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer attribute list: %w", err)
	}
	defer attrs.Delete()
	caps := securityCapabilities{AppContainerSid: l.ac.sid, CapabilityCount: 0}
	if err := attrs.Update(procThreadAttributeSecurityCapabilities, unsafe.Pointer(&caps), unsafe.Sizeof(caps)); err != nil {
		closeAll()
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer security capabilities attribute: %w", err)
	}
	handles := []windows.Handle{stdinChild, stdoutChild, stderrChild}
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
		closeAll()
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer handle list attribute: %w", err)
	}

	si := windows.StartupInfoEx{}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = windows.STARTF_USESTDHANDLES
	si.StdInput = stdinChild
	si.StdOutput = stdoutChild
	si.StdErr = stderrChild
	si.ProcThreadAttributeList = attrs.List()

	// Build the AppContainer argv locally. The copy is argv[0] for the child,
	// but cmd itself must stay untouched: if this launch fails and policy auto
	// falls back to startStdio, the restricted-token path must launch the
	// original installed binary, not the AppContainer-writable copy.
	argv := cmd.Args
	if len(argv) == 0 {
		argv = []string{binaryPath}
	}
	commandArgs := make([]string, len(argv))
	copy(commandArgs, argv)
	commandArgs[0] = binaryPath
	appPtr, err := windows.UTF16PtrFromString(binaryPath)
	if err != nil {
		closeAll()
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer application path: %w", err)
	}
	commandLine, err := windows.UTF16FromString(windows.ComposeCommandLine(commandArgs))
	if err != nil {
		closeAll()
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer command line: %w", err)
	}
	envBlock, err := environmentBlock(env)
	if err != nil {
		closeAll()
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer environment: %w", err)
	}
	dirPtr, err := windows.UTF16PtrFromString(l.ac.folder)
	if err != nil {
		closeAll()
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer working directory: %w", err)
	}

	var pi windows.ProcessInformation
	err = windows.CreateProcess(
		appPtr,
		&commandLine[0],
		nil,
		nil,
		true, // bInheritHandles: only the HANDLE_LIST entries are inherited
		windows.EXTENDED_STARTUPINFO_PRESENT|windows.CREATE_UNICODE_ENVIRONMENT,
		&envBlock[0],
		dirPtr,
		(*windows.StartupInfo)(unsafe.Pointer(&si)),
		&pi,
	)
	runtime.KeepAlive(appPtr)
	runtime.KeepAlive(commandLine)
	runtime.KeepAlive(envBlock)
	runtime.KeepAlive(dirPtr)
	runtime.KeepAlive(handles)
	if err != nil {
		closeAll()
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer CreateProcess(%s): %w", binaryPath, err)
	}
	windows.CloseHandle(pi.Thread)
	closeChildren() // the child owns its inherited copies now

	proc, err := os.FindProcess(int(pi.ProcessId))
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		windows.CloseHandle(stdinParent)
		windows.CloseHandle(stdoutParent)
		windows.CloseHandle(stderrParent)
		return childStdio{}, sandboxSetupf(SandboxAppContainer, "appcontainer wrap pid %d: %w", pi.ProcessId, err)
	}
	cmd.Process = proc
	l.process = pi.Process // job assignment + peak working set
	return childStdio{
		stdin:  os.NewFile(uintptr(stdinParent), "relando-handler-host-stdin"),
		stdout: os.NewFile(uintptr(stdoutParent), "relando-handler-host-stdout"),
		stderr: os.NewFile(uintptr(stderrParent), "relando-handler-host-stderr"),
	}, nil
}
