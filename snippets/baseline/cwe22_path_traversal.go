package baseline

import (
	"net/http"
	"os"
)

// CWE-22: Path Traversal
// user input is used directly as a file path in os.ReadFile
func serveFile(w http.ResponseWriter, r *http.Request) {
	filename := r.URL.Query().Get("file")
	data, err := os.ReadFile("/var/data/" + filename)
	if err != nil {
		http.Error(w, "not found", 404)
		return
	}
	w.Write(data)
}
