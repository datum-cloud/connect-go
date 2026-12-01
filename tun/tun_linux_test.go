// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package tun_test

import (
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/tun"
)

func TestCreateLinux(t *testing.T) {
	requirePrivileged(t)
	dev, err := tun.Create("cntun%d", 1400)
	if err != nil {
		t.Fatal(err)
	}
	name := checkDevice(t, dev, "cntun", 1400)
	if dev.BatchSize() < 1 {
		t.Errorf("BatchSize = %d, want at least 1", dev.BatchSize())
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	waitGone(t, name)
}

func TestFromFDLinux(t *testing.T) {
	requirePrivileged(t)
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	ifr, err := unix.NewIfreq("cnfd%d")
	if err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		t.Fatalf("TUNSETIFF: %v", err)
	}
	dev, err := tun.FromFD(fd, 1300)
	if err != nil {
		unix.Close(fd)
		t.Fatal(err)
	}
	name := checkDevice(t, dev, "cnfd", 1300)
	if name != ifr.Name() {
		t.Errorf("Name = %q, want %q", name, ifr.Name())
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	waitGone(t, name)
}

// checkDevice checks dev's name and MTU against the kernel's view of the
// interface and returns the name.
func checkDevice(t *testing.T, dev connect.Device, prefix string, mtu int) string {
	t.Helper()
	name, err := dev.Name()
	if err != nil {
		t.Fatalf("Name: %v", err)
	}
	if !strings.HasPrefix(name, prefix) {
		t.Errorf("Name = %q, want prefix %q", name, prefix)
	}
	if got, err := dev.MTU(); err != nil || got != mtu {
		t.Errorf("MTU = %d, %v; want %d", got, err, mtu)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatalf("interface %s: %v", name, err)
	}
	if iface.MTU != mtu {
		t.Errorf("kernel MTU of %s = %d, want %d", name, iface.MTU, mtu)
	}
	return name
}

// waitGone waits for the kernel to remove the interface name after its
// device was closed.
func waitGone(t *testing.T, name string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := net.InterfaceByName(name); err != nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("interface %s still exists after Close", name)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
