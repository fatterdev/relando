# Windows packaging

The Windows release asset is a ZIP bundle so the Agent, handler host and updater
stay in the same directory:

```
relando-agent-windows-amd64-<version>.zip
  relando-agent.exe
  relando-handler-host.exe
  relando-agent-updater.exe
  relando-agent-release.json
  relando-agent-<version>.sig.json
```

The winget manifest uses `InstallerType: zip` with nested portable files. The
Agent is a Windows service, not a portable app: `winget install` places the
binaries and creates command aliases, then the operator registers the service
with the normal service tooling. The release notes and `docs/public/verify.md`
state this explicitly.

## Generate the manifests

Run after the ZIP is published:

```powershell
pwsh ./packaging/winget/generate.ps1 -Version 1.0.0
```

The generator downloads nothing: it reads the local ZIP, computes SHA-256 and
renders `manifests/r/Relando/RelandoAgent/<version>/` from the templates. Pass
`-ZipPath` to use a downloaded release asset instead of the default `dist/`
path.

Validate before submitting to `microsoft/winget-pkgs`:

```powershell
winget validate --manifest ./packaging/winget/manifests/r/Relando/RelandoAgent/1.0.0
```

The submission to `microsoft/winget-pkgs` is a separate external pull request;
the project does not automate it. Scoop is optional: `packaging/scoop` contains
a template and a generator for a bucket entry.
