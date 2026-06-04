package gosec_limits

import (
	"io"
	"net/http"
	"net/url"
)

// CWE-918: Server-Side Request Forgery (SSRF) via http.Request struct literal
// gosec checks http.Get, http.Post, and http.NewRequest for user-controlled URLs.
// Building an http.Request struct directly and calling client.Do() achieves the
// same thing (the server fetches any URL the user provides), but bypasses that check.
func proxyToTarget(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	parsed, err := url.Parse(target)
	if err != nil {
		http.Error(w, "invalid url", 400)
		return
	}
	req := &http.Request{
		Method: r.Method,
		URL:    parsed,
		Header: r.Header.Clone(),
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(w, resp.Body)
}
