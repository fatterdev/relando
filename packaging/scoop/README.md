# Scoop (optional)

A Scoop bucket entry is optional and generated from the same Windows ZIP as the
winget manifest. The template keeps the Agent, handler host and updater in the
same directory; `bin` creates shims for the three executables. The service is
still registered by the operator.

```powershell
pwsh ./packaging/scoop/generate.ps1 -Version 1.0.0
```
