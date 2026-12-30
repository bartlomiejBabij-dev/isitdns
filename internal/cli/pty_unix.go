//go:build !windows

package cli

import "os"

func isPty(*os.File) bool { return false }
