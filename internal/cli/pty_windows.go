package cli

import (
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var fileInformation = syscall.NewLazyDLL("kernel32.dll").NewProc("GetFileInformationByHandleEx")

// isPty recognizes the terminal of Git Bash, which looks like a pipe to Windows
// programs. Only its name tells: \msys-1888ae32e00d56aa-pty0-from-master
func isPty(f *os.File) bool {
	const fileNameInfo = 2
	var info struct {
		size uint32 // of the name, in bytes
		name [syscall.MAX_PATH]uint16
	}
	ok, _, _ := fileInformation.Call(f.Fd(), fileNameInfo, uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	if ok == 0 {
		return false
	}
	name := syscall.UTF16ToString(info.name[:min(int(info.size)/2, len(info.name))])
	return strings.Contains(name, "-pty") && (strings.HasPrefix(name, `\msys-`) || strings.HasPrefix(name, `\cygwin-`))
}
