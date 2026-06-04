package baseline

import (
	"fmt"
	"net/http"
)

// CWE-79: Cross-Site Scripting (XSS)
// user input written directly into HTML response without escaping
func search(w http.ResponseWriter, r *http.Request) {
	query := r.FormValue("q")
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprintf(w, "<h1>Results for: %s</h1>", query)
}

func showProfile(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	w.Write([]byte("<div class=\"profile\"><h2>" + name + "</h2></div>"))
}
