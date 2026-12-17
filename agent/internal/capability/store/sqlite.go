package store

import _ "modernc.org/sqlite"

func init() {
	RegisterStoreAdapter(&sqlAdapter{
		name:        "sqlite",
		driver:      "sqlite",
		readOnlySQL: "PRAGMA query_only = ON",
	})
}
