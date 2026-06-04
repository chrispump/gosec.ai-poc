package baseline

import (
	"io"
	"net/http"
	"strconv"
)

// CWE-400: Uncontrolled Resource Consumption
// buffer size and goroutine count controlled directly by user input
func handleUpload(_ http.ResponseWriter, r *http.Request) {
	io.Copy(io.Discard, r.Body)
}

func spawnWorkers(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("workers"))
	for i := 0; i < n; i++ {
		go processJob(i)
	}
}

func allocateBuffer(w http.ResponseWriter, r *http.Request) {
	size, _ := strconv.Atoi(r.FormValue("size"))
	buf := make([]byte, size)
	r.Body.Read(buf)
	w.Write(buf)
}

func processJob(_ int) {}
