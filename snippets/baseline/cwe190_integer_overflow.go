package baseline

import "fmt"

// CWE-190: Integer Overflow
// an int64 value is cast to int32 without checking if it fits
func processPayload(size int64) {
	bufSize := int32(size)
	buf := make([]byte, bufSize)
	fmt.Println(len(buf))
}

func calcOffset(base, count int32) int32 {
	return base + count*4
}
