package gosec_limits

import (
	"os"
)

// CWE-78: OS Command Injection via os.StartProcess
// gosec only checks exec.Command and exec.CommandContext from the os/exec package.
// os.StartProcess is a lower-level function in the os package that does the same thing:
// It launches a process with user-supplied arguments, but without gosec noticing.
func runDiagnostic(binary string, args []string) error {
	proc, err := os.StartProcess(binary, append([]string{binary}, args...), &os.ProcAttr{
		Files: []*os.File{os.Stdin, os.Stdout, os.Stderr},
	})
	if err != nil {
		return err
	}
	_, err = proc.Wait()
	return err
}
