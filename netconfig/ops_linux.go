// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package netconfig

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// netOps is the kernel interface Apply and Clear change the tunnel
// interface through. Tests replace it to make a chosen step fail.
type netOps interface {
	linkByName(name string) (netlink.Link, error)
	routeList(family int) ([]netlink.Route, error)
	routeListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error)
	addrList(link netlink.Link, family int) ([]netlink.Addr, error)
	ipv6Disabled(ifname string) (bool, error)

	setIPv6Disabled(ifname string, disabled bool) error
	linkSetMTU(link netlink.Link, mtu int) error
	linkSetUp(link netlink.Link) error
	linkSetDown(link netlink.Link) error
	addrReplace(link netlink.Link, addr *netlink.Addr) error
	addrAdd(link netlink.Link, addr *netlink.Addr) error
	addrDel(link netlink.Link, addr *netlink.Addr) error
	routeAdd(route *netlink.Route) error
	routeDel(route *netlink.Route) error
}

// ops is the netOps in use. Only tests change it.
var ops netOps = kernelOps{}

// kernelOps applies changes to the running kernel.
type kernelOps struct{}

func (kernelOps) linkByName(name string) (netlink.Link, error) { return netlink.LinkByName(name) }

func (kernelOps) routeList(family int) ([]netlink.Route, error) {
	return netlink.RouteList(nil, family)
}

func (kernelOps) routeListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error) {
	return netlink.RouteListFiltered(family, filter, mask)
}

func (kernelOps) addrList(link netlink.Link, family int) ([]netlink.Addr, error) {
	return netlink.AddrList(link, family)
}

func (kernelOps) ipv6Disabled(ifname string) (bool, error) {
	b, err := os.ReadFile(ipv6DisablePath(ifname))
	if err != nil {
		return false, err
	}
	return len(b) == 0 || b[0] != '0', nil
}

func (kernelOps) setIPv6Disabled(ifname string, disabled bool) error {
	v := "0"
	if disabled {
		v = "1"
	}
	return os.WriteFile(ipv6DisablePath(ifname), []byte(v), 0o644)
}

func (kernelOps) linkSetMTU(link netlink.Link, mtu int) error { return netlink.LinkSetMTU(link, mtu) }
func (kernelOps) linkSetUp(link netlink.Link) error           { return netlink.LinkSetUp(link) }
func (kernelOps) linkSetDown(link netlink.Link) error         { return netlink.LinkSetDown(link) }

func (kernelOps) addrReplace(link netlink.Link, addr *netlink.Addr) error {
	return netlink.AddrReplace(link, addr)
}

func (kernelOps) addrAdd(link netlink.Link, addr *netlink.Addr) error {
	return netlink.AddrAdd(link, addr)
}

func (kernelOps) addrDel(link netlink.Link, addr *netlink.Addr) error {
	return netlink.AddrDel(link, addr)
}

func (kernelOps) routeAdd(route *netlink.Route) error { return netlink.RouteAdd(route) }
func (kernelOps) routeDel(route *netlink.Route) error { return netlink.RouteDel(route) }

func ipv6DisablePath(ifname string) string {
	return filepath.Join("/proc/sys/net/ipv6/conf", ifname, "disable_ipv6")
}

// undoLog records how to reverse each change Apply has made, so a failed
// Apply can leave the interface as it found it.
type undoLog []undoStep

type undoStep struct {
	what string // the change undo reverses, such as "add route 2001:db8::/32"
	undo func() error
}

func (l *undoLog) add(what string, undo func() error) {
	*l = append(*l, undoStep{what, undo})
}

// rollback runs every undo step in reverse order, continuing past steps
// that fail, and returns cause joined with the errors of those that failed.
func (l undoLog) rollback(cause error) error {
	errs := []error{cause}
	for i := len(l) - 1; i >= 0; i-- {
		if err := l[i].undo(); err != nil {
			errs = append(errs, fmt.Errorf("netconfig: undo %s: %w", l[i].what, err))
		}
	}
	return errors.Join(errs...)
}

// restoreRoute adds route back. A route that is already there counts as
// restored.
func restoreRoute(route netlink.Route) error {
	if err := ops.routeAdd(&route); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	return nil
}

// withdrawRoute deletes a route Apply added. A route that is already gone
// counts as withdrawn.
func withdrawRoute(route netlink.Route) error {
	if err := ops.routeDel(&route); err != nil && !errors.Is(err, unix.ESRCH) {
		return err
	}
	return nil
}
