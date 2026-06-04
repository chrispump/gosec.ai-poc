package baseline

import (
	"net/http"
	"os/exec"
)

// CWE-78: OS Command Injection
// user input is passed as an argument to exec.Command
func runDiag(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("host")
	out, err := exec.Command("sh", "-c", "ping -c 1 "+target).Output()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Write(out)
}

func scanPort(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("bash", "-c", "nmap "+host).CombinedOutput()
	w.Write(out)
}
