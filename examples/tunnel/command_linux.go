// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const commandPath = "/usr/local/bin:/usr/bin:/bin"

func runChild(ctx context.Context, argv []string) error {
	path, err := childExecutable(argv[0])
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, path, argv[1:]...)
	cmd.Args[0] = argv[0]
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = []string{"PATH=" + commandPath}
	if os.Geteuid() == 0 {
		credential, err := sudoCredential(os.Getenv("SUDO_UID"), os.Getenv("SUDO_GID"))
		if err != nil {
			return err
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: credential}
	}

	// Run on a dedicated thread that Go retires when the command goroutine exits.
	// The child inherits these restrictions even when the tunnel has capabilities.
	runtime.LockOSThread()
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return os.NewSyscallError("clear ambient capabilities", err)
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return os.NewSyscallError("block privilege gains", err)
	}
	return cmd.Run()
}

func childExecutable(name string) (string, error) {
	if strings.ContainsRune(name, '/') {
		return exec.LookPath(name)
	}
	for _, directory := range filepath.SplitList(commandPath) {
		if path, err := exec.LookPath(filepath.Join(directory, name)); err == nil {
			return path, nil
		}
	}
	return "", &exec.Error{Name: name, Err: exec.ErrNotFound}
}

func sudoCredential(uidValue, gidValue string) (*syscall.Credential, error) {
	uid, uidErr := strconv.ParseUint(uidValue, 10, 32)
	gid, gidErr := strconv.ParseUint(gidValue, 10, 32)
	if uidErr != nil || gidErr != nil || uid == 0 || gid == 0 || uid == math.MaxUint32 || gid == math.MaxUint32 {
		return nil, errors.New("command requires a non-root invoking user when the tunnel runs as root")
	}
	// Go clears supplementary groups before changing to this user's UID and GID.
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, nil
}
