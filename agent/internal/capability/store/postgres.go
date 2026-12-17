package store

import _ "github.com/jackc/pgx/v5/stdlib"

func init() {
	RegisterStoreAdapter(&sqlAdapter{
		name:   "postgres",
		driver: "pgx",
		// Session-level read-only mode; applies to every statement and
		// transaction on the single pooled connection.
		readOnlySQL: "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY",
	})
}
