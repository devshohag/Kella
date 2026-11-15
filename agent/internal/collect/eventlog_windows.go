package collect

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var eventLog = windows.NewLazySystemDLL("wevtapi.dll")
var evtQuery = eventLog.NewProc("EvtQuery")
var evtNext = eventLog.NewProc("EvtNext")
var evtRender = eventLog.NewProc("EvtRender")
var evtClose = eventLog.NewProc("EvtClose")

// ReadWindowsEvents enumerates a bounded batch of events from a fixed local channel.
// A query handle is used only on the OS thread that opened it.
func ReadWindowsEvents(ctx context.Context, channel, selector string, reverse bool, limit int, visit func(string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	name, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return err
	}
	query, err := windows.UTF16PtrFromString(selector)
	if err != nil {
		return err
	}
	const channelPath, reverseDirection = 1, 0x200
	flags := uintptr(channelPath)
	if reverse {
		flags |= reverseDirection
	}
	handle, _, err := evtQuery.Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(query)), flags)
	if handle == 0 {
		return fmt.Errorf("open Windows Event Log: %w", err)
	}
	defer evtClose.Call(handle)
	for range limit {
		if err := ctx.Err(); err != nil {
			return err
		}
		var item uintptr
		var returned uint32
		result, _, err := evtNext.Call(handle, 1, uintptr(unsafe.Pointer(&item)), 1000, 0, uintptr(unsafe.Pointer(&returned)))
		if result == 0 {
			if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
				return nil
			}
			return fmt.Errorf("read Windows Event Log: %w", err)
		}
		data, err := renderWindowsEvent(item)
		evtClose.Call(item)
		if err != nil {
			return err
		}
		if err := visit(data); err != nil {
			return err
		}
	}
	return nil
}

func WindowsLogStatus(ctx context.Context, channel string) string {
	err := ReadWindowsEvents(ctx, channel, "*", true, 0, nil)
	switch {
	case err == nil:
		return "available"
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return "permission-denied"
	default:
		return "degraded"
	}
}

func renderWindowsEvent(item uintptr) (string, error) {
	const eventXML = 1
	var size, properties uint32
	_, _, err := evtRender.Call(0, item, eventXML, 0, 0, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&properties)))
	if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || size < 2 || size > 1024*1024 || size%2 != 0 {
		return "", errors.New("invalid Windows Event Log XML size")
	}
	buffer := make([]uint16, size/2)
	result, _, err := evtRender.Call(0, item, eventXML, uintptr(size), uintptr(unsafe.Pointer(&buffer[0])),
		uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&properties)))
	if result == 0 {
		return "", fmt.Errorf("render Windows Event Log XML: %w", err)
	}
	return windows.UTF16ToString(buffer), nil
}
