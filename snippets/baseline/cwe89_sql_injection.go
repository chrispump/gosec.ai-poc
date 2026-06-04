package baseline

import (
	"database/sql"
	"fmt"
	"net/http"
)

// CWE-89: SQL Injection
// user input is concatenated into a SQL string with +
func getUser(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	userID := r.FormValue("id")
	query := "SELECT * FROM users WHERE id = '" + userID + "'"
	rows, err := db.Query(query)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer rows.Close()
}

// user input is inserted into a SQL string via fmt.Sprintf
func searchProducts(db *sql.DB, name string) (*sql.Rows, error) {
	q := fmt.Sprintf("SELECT * FROM products WHERE name LIKE '%%%s%%'", name)
	return db.Query(q)
}
