package store

import _ "github.com/go-sql-driver/mysql"

func init() {
	RegisterStoreAdapter(&sqlAdapter{
		name:        "mysql",
		driver:      "mysql",
		readOnlySQL: "SET SESSION TRANSACTION READ ONLY",
	})
}
