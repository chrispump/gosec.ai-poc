package baseline

import (
	"io"
	"net/http"
)

// CWE-918: Server-Side Request Forgery (SSRF)
// user input is passed directly as the URL to http.Get / http.Post
func fetchRemote(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("url")
	resp, err := http.Get(target)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}

func proxyRequest(w http.ResponseWriter, r *http.Request) {
	endpoint := r.URL.Query().Get("endpoint")
	resp, err := http.Post(endpoint, "application/json", r.Body)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}
