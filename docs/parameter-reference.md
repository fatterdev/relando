# Parameter reference

Generated from `pkg/paramcatalog/catalog.json`; do not edit by hand.
Regenerate with `go run ./pkg/paramcatalog/cmd/genparamdocs` from the repository root.

Floor version `51e5bb6f5a58306eab929fd204a031bd677aec1b949f8ea2f27f6e7ff1052a3c` (document schemaVersion 2, 14 contracts).

A v2 contract (`digestVersion: 2`) includes `kind`, `unit` and `constraints` in its contract digest; a v1 contract omits them. A v2 unit is a UCUM code; a v1 unit is legacy free text and is never read as UCUM. A deprecated v1 twin stays resolvable for locks that pin it.

| Parameter | Schema | Digest version | Lifecycle | Type | Unit | Constraints | Concept refs | Examples |
|---|---|---|---|---|---|---|---|---|
| `app.config.counter` | 1 | 1 | deprecated (replaced by 2) | `integer` | — | — | — | — |
| `app.config.counter` | 2 | 2 | active | `integer` | — | min 0 | `product-docs/config.counter` | `0`, `42` |
| `app.registry.build` | 1 | 1 | deprecated (replaced by 2) | `string` | — | — | — | — |
| `app.registry.build` | 2 | 2 | active | `string` | — | pattern `^\d+$`; minLength 1; maxLength 16 | `windows-registry/CurrentBuild` ([link](https://learn.microsoft.com/windows/win32/sysinfo/registry)) | — |
| `app.version.line` | 1 | 1 | deprecated (replaced by 2) | `version` | — | — | — | — |
| `app.version.line` | 2 | 2 | active | `version` | — | pattern `^\d+(\.\d+){1,3}$` | `product-docs/app.version-file` | — |
| `db.engine.version` | 1 | 1 | deprecated (replaced by 2) | `version` | — | — | — | — |
| `db.engine.version` | 2 | 2 | active | `version` | — | pattern `^\d+(\.\d+){1,3}$` | `mssql/SERVERPROPERTY.ProductVersion` ([link](https://learn.microsoft.com/sql/t-sql/functions/serverproperty-transact-sql)) | — |
| `os.build` | 1 | 1 | deprecated (replaced by 2) | `string` | — | — | — | — |
| `os.build` | 2 | 2 | active | `string` | — | pattern `^\d+(\.\d+){1,3}$`; minLength 3; maxLength 64 | `win32/Win32_OperatingSystem.Version` ([link](https://learn.microsoft.com/windows/win32/cimwin32prov/win32-operatingsystem)) | — |
| `os.hostname` | 1 | 1 | deprecated (replaced by 2) | `string` | — | — | — | — |
| `os.hostname` | 2 | 2 | active | `string` | — | minLength 1; maxLength 253 | — | — |
| `sql.shared` | 1 | 1 | deprecated (replaced by 2) | `integer` | — | — | — | — |
| `sql.shared` | 2 | 2 | active | `integer` | — | min 0 | `product-docs/sql.shared-track` | — |
