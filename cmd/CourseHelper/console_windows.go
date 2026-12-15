//go:build windows

package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// 仅调整双击启动等独占控制台，避免改变父 shell 的代码页。
// Go 自身使用宽字符接口，设置失败也可继续启动。
func init() {
	var pid uint32
	list := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleProcessList")
	if list.Find() != nil {
		return
	}
	n, _, _ := list.Call(uintptr(unsafe.Pointer(&pid)), 1)
	if n == 1 && pid == windows.GetCurrentProcessId() {
		_ = windows.SetConsoleCP(65001)
		_ = windows.SetConsoleOutputCP(65001)
	}
}
