package store

import _ "github.com/microsoft/go-mssqldb"

func init() {
	// SQL Server has no session-level read-only transaction; read-only mode is
	// enforced by the statement classifier plus the least-privilege account.
	RegisterStoreAdapter(&sqlAdapter{
		name:   "sqlserver",
		driver: "sqlserver",
	})
}
