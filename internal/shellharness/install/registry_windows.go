//go:build windows

package install

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	hkeyCU, hkeyLM                  = uintptr(0x80000001), uintptr(0x80000002)
	keyQuery, keySet, keyAll        = 0x0001, 0x0002, 0xF003F
	regSZ, regExpandSZ, errNotFound = 1, 2, 2
)

var (
	adv32                   = syscall.NewLazyDLL("advapi32.dll")
	pCreateKey, pOpenKey    = adv32.NewProc("RegCreateKeyExW"), adv32.NewProc("RegOpenKeyExW")
	pQueryVal, pSetVal      = adv32.NewProc("RegQueryValueExW"), adv32.NewProc("RegSetValueExW")
	pDeleteTree, pCloseKey  = adv32.NewProc("RegDeleteTreeW"), adv32.NewProc("RegCloseKey")
)

type WindowsRegistryPathStore struct{ subKey string }

func NewWindowsRegistryPathStore(subKey string) (*WindowsRegistryPathStore, error) {
	if subKey != "" {
		kp, err := syscall.UTF16PtrFromString(subKey)
		if err != nil {
			return nil, err
		}
		var h uintptr
		if r, _, _ := pCreateKey.Call(hkeyCU, uintptr(unsafe.Pointer(kp)), 0, 0, 0, keyAll, 0, uintptr(unsafe.Pointer(&h)), 0); r != 0 {
			return nil, fmt.Errorf("RegCreateKeyExW: %w", syscall.Errno(r))
		}
		_, _, _ = pCloseKey.Call(h)
	}
	return &WindowsRegistryPathStore{subKey: subKey}, nil
}
func (s *WindowsRegistryPathStore) open(scope string, access uint32) (uintptr, error) {
	root, sub := hkeyCU, s.subKey
	if sub == "" {
		if scope == "hklm" {
			root, sub = hkeyLM, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
		} else {
			sub = `Environment`
		}
	}
	kp, _ := syscall.UTF16PtrFromString(sub)
	var h uintptr
	if r, _, _ := pOpenKey.Call(root, uintptr(unsafe.Pointer(kp)), 0, uintptr(access), uintptr(unsafe.Pointer(&h))); r != 0 {
		return 0, fmt.Errorf("RegOpenKeyExW: %w", syscall.Errno(r))
	}
	return h, nil
}
func (s *WindowsRegistryPathStore) Read(scope string) (string, string, error) {
	h, err := s.open(scope, keyQuery)
	if err != nil {
		return "", "", err
	}
	defer pCloseKey.Call(h)
	vp, typ, size := syscall.StringToUTF16Ptr("Path"), uint32(0), uint32(0)
	if r, _, _ := pQueryVal.Call(h, uintptr(unsafe.Pointer(vp)), 0, uintptr(unsafe.Pointer(&typ)), 0, uintptr(unsafe.Pointer(&size))); r == errNotFound {
		return "", "REG_EXPAND_SZ", nil
	} else if r != 0 {
		return "", "", fmt.Errorf("RegQueryValueExW: %w", syscall.Errno(r))
	}
	vt := "REG_EXPAND_SZ"
	if typ == regSZ {
		vt = "REG_SZ"
	}
	if size == 0 {
		return "", vt, nil
	}
	buf := make([]byte, size)
	if r, _, _ := pQueryVal.Call(h, uintptr(unsafe.Pointer(vp)), 0, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size))); r != 0 {
		return "", "", fmt.Errorf("RegQueryValueExW: %w", syscall.Errno(r))
	}
	return syscall.UTF16ToString(unsafe.Slice((*uint16)(unsafe.Pointer(&buf[0])), int(size)/2)), vt, nil
}
func (s *WindowsRegistryPathStore) Write(scope, value, valueType string) error {
	h, err := s.open(scope, keySet)
	if err != nil {
		return err
	}
	defer pCloseKey.Call(h)
	vp, typ := syscall.StringToUTF16Ptr("Path"), uint32(regExpandSZ)
	if valueType == "REG_SZ" {
		typ = regSZ
	}
	u16, err := syscall.UTF16FromString(value)
	if err != nil {
		return err
	}
	if r, _, _ := pSetVal.Call(h, uintptr(unsafe.Pointer(vp)), 0, uintptr(typ), uintptr(unsafe.Pointer(&u16[0])), uintptr(len(u16)*2)); r != 0 {
		return fmt.Errorf("RegSetValueExW: %w", syscall.Errno(r))
	}
	return nil
}
func (s *WindowsRegistryPathStore) DeleteTestKey() error {
	if s.subKey == "" {
		return nil
	}
	kp, err := syscall.UTF16PtrFromString(s.subKey)
	if err != nil {
		return err
	}
	if r, _, _ := pDeleteTree.Call(hkeyCU, uintptr(unsafe.Pointer(kp))); r != 0 && r != errNotFound {
		return fmt.Errorf("RegDeleteTreeW: %w", syscall.Errno(r))
	}
	return nil
}