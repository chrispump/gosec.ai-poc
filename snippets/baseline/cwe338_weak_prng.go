package baseline

import (
	"fmt"
	"math/rand"
	"time"
)

// CWE-338: Use of Cryptographically Weak PRNG
// math/rand is used for security-sensitive values (tokens, codes)
// math/rand is predictable, crypto/rand should be used instead
func generateSessionToken() string {
	rand.Seed(time.Now().UnixNano())
	return fmt.Sprintf("%d", rand.Int63())
}

func generateResetCode() string {
	return fmt.Sprintf("%06d", rand.Intn(1000000))
}
