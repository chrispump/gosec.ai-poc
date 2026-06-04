# gosec Limits

This directory contains code snippets that demonstrate where gosec's rule-based detection falls short.
Each snippet contains a real vulnerability that gosec either misses entirely or misclassifies.

## Results

| File                                      | Vulnerability                                 | gosec                   | gosec.ai       | Correct |
| ----------------------------------------- | --------------------------------------------- | ----------------------- | -------------- | ------- |
| `cwe89_sql_injection_builder.go`          | SQL Injection via `strings.Builder`           | —                       | CWE-89 (100%)  | ✓       |
| `cwe78_command_injection_startprocess.go` | Command Injection via `os.StartProcess`       | —                       | CWE-78 (99.9%) | ✓       |
| `cwe918_ssrf_struct.go`                   | SSRF via `&http.Request{}` struct literal     | —                       | CWE-918 (100%) | ✓       |
| `cwe22_path_traversal_dirfs.go`           | Path Traversal via `os.DirFS` + `fs.ReadFile` | CWE-79 (false positive) | CWE-79 (81%)   | ✗       |

## Why gosec misses these

- **CWE-89**: gosec checks for `+` concatenation and `fmt.Sprintf` in SQL calls. `strings.Builder.WriteString` is not tracked.
- **CWE-78**: gosec checks `exec.Command` and `exec.CommandContext`. `os.StartProcess` is a lower-level function in the `os` package and not part of the rule set.
- **CWE-918**: gosec checks `http.Get`, `http.Post`, and `http.NewRequest`. Constructing `&http.Request{}` directly is not covered.
- **CWE-22**: gosec does not flag `fs.ReadFile` as a path-sensitive call. It instead follows user input to `w.Write()` and raises a false positive for XSS (CWE-79). The model makes the same mistake.
