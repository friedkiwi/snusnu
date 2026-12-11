//go:build !unix

package server

// printDiskFree is not implemented here; the free-space floor is not
// checked.
func printDiskFree(string) (int64, bool) { return 0, false }
