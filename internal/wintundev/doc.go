// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Package wintundev is the Windows TUN device that tun.Create returns: a
// Wintun session read and written as a wireguard-go tun.Device.
//
// It follows wireguard-go's own Wintun device (tun.NativeTun), with one
// addition: ReadContext, a Read that returns ctx's error, without taking a
// packet, once ctx ends. wireguard-go's device keeps its session to itself,
// so its blocked Read can only be ended by a packet or by closing the
// device. Owning the session lets ReadContext wait on the session's read
// event and on an event that ctx's end signals, so a stopped client can end
// its read and leave the open device to the next one.
//
// The device takes its session as an interface, so tests on Windows can
// drive the same read loop over a fake ring with real Windows events.
package wintundev
