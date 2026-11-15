package collect

import (
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

var kernel = windows.NewLazySystemDLL("kernel32.dll")
var getSystemTimes = kernel.NewProc("GetSystemTimes")
var globalMemoryStatus = kernel.NewProc("GlobalMemoryStatusEx")
var getTickCount = kernel.NewProc("GetTickCount64")

type memoryStatus struct {
	length, load                                                                          uint32
	physical, available, pageFile, availablePageFile, virtual, availableVirtual, reserved uint64
}

func readCPU() (idle, total uint64, err error) {
	var idleTime, kernelTime, userTime windows.Filetime
	ok, _, err := getSystemTimes.Call(uintptr(unsafe.Pointer(&idleTime)), uintptr(unsafe.Pointer(&kernelTime)), uintptr(unsafe.Pointer(&userTime)))
	if ok == 0 {
		return 0, 0, err
	}
	count := func(t windows.Filetime) uint64 { return uint64(t.HighDateTime)<<32 | uint64(t.LowDateTime) }
	return count(idleTime), count(kernelTime) + count(userTime), nil
}

func memory() memoryStatus {
	var status memoryStatus
	status.length = uint32(unsafe.Sizeof(status))
	_, _, _ = globalMemoryStatus.Call(uintptr(unsafe.Pointer(&status)))
	return status
}

func RAMMb() int { return int(memory().physical / (1024 * 1024)) }
func memPct() float64 {
	status := memory()
	if status.physical == 0 || status.available > status.physical {
		return 0
	}
	return round1(100 * float64(status.physical-status.available) / float64(status.physical))
}

func systemVolume() string {
	if drive := filepath.VolumeName(os.Getenv("SystemRoot")); len(drive) == 2 {
		return drive + `\`
	}
	return `C:\`
}

func diskPct(path string) float64 {
	root, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0
	}
	var total, free uint64
	if err := windows.GetDiskFreeSpaceEx(root, nil, &total, &free); err != nil || total == 0 || total < free {
		return 0
	}
	return round1(100 * float64(total-free) / float64(total))
}

func load1() float64 { return 0 }
func uptime() int64  { value, _, _ := getTickCount.Call(); return int64(value / 1000) }
