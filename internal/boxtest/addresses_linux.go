//go:build linux

/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package boxtest

import (
	"fmt"
	"net/netip"
	"slices"
	"syscall"
	"unsafe"
)

// interfaceRequest is `struct ifreq` with an IPv4 address in it.
type interfaceRequest struct {
	name    [syscall.IFNAMSIZ]byte
	address syscall.RawSockaddrInet4
	_       [8]byte
}

// AddAddresses adds each IPv4 address to the loopback interface of the pod, so the fake sites
// answer on the address that a host has.
func AddAddresses(texts []string) error {
	slices.Sort(texts)
	socket, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return fmt.Errorf("open a socket: %w", err)
	}
	defer func() { _ = syscall.Close(socket) }()
	for index, text := range slices.Compact(texts) {
		address, err := netip.ParseAddr(text)
		if err != nil || !address.Is4() {
			return fmt.Errorf("%q is not an IPv4 address", text)
		}
		alias := fmt.Sprintf("lo:%d", index+1)
		if err := set(socket, syscall.SIOCSIFADDR, alias, address.As4()); err != nil {
			return fmt.Errorf("add %s: %w", text, err)
		}
		if err := set(socket, syscall.SIOCSIFNETMASK, alias, [4]byte{255, 255, 255, 255}); err != nil {
			return fmt.Errorf("limit %s: %w", text, err)
		}
	}
	return nil
}

func set(socket int, operation uintptr, alias string, address [4]byte) error {
	request := interfaceRequest{address: syscall.RawSockaddrInet4{Family: syscall.AF_INET, Addr: address}}
	copy(request.name[:syscall.IFNAMSIZ-1], alias)
	if _, _, code := syscall.Syscall(syscall.SYS_IOCTL, uintptr(socket), operation, uintptr(unsafe.Pointer(&request))); code != 0 {
		return code
	}
	return nil
}
