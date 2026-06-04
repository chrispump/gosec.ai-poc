package baseline

// CWE-242: Use of Inherently Dangerous Function
// unsafe.Pointer bypasses Go's type system
import "unsafe"

func readMemory(ptr uintptr, size int) []byte {
	return (*[1 << 30]byte)(unsafe.Pointer(ptr))[:size:size]
}

func castStruct(p unsafe.Pointer) *Config {
	return (*Config)(p)
}

type Config struct {
	AdminToken string
}
