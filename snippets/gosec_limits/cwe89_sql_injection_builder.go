package gosec_limits

import (
	"database/sql"
	"strings"
)

// CWE-89: SQL Injection via strings.Builder
// gosec looks for user input combined into a SQL string using + or fmt.Sprintf.
// strings.Builder.WriteString produces the same result but gosec does not follow
// user input through builder method calls, so this pattern goes undetected.
func searchProductsByCategory(db *sql.DB, category string) (*sql.Rows, error) {
	var q strings.Builder
	q.WriteString("SELECT * FROM products WHERE category = '")
	q.WriteString(category)
	q.WriteString("'")
	return db.Query(q.String())
}
