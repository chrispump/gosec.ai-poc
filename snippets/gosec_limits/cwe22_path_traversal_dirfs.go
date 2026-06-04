package gosec_limits

import (
	"io/fs"
	"net/http"
	"os"
)

// CWE-22: Path Traversal via os.DirFS + fs.ReadFile
// gosec only checks older file-open functions (os.Open, os.ReadFile etc.), not the newer fs.ReadFile API.
// Instead it notices user input reaching w.Write() and flags it as XSS,
// a false positive for CWE-79 and a false negative for CWE-22 (path traversal goes undetected).
// The actual risk is a filename like "../../../etc/passwd", that escapes the intended directory.
func serveStaticFile(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	fsys := os.DirFS("/var/www/static")
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		http.Error(w, "not found", 404)
		return
	}
	_, _ = w.Write(data)
}
