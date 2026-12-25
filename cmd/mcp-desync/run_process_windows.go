//go:build windows

package main

import (
	"os/exec"
	"syscall"
)

// Windows does not support the Unix process-group setup.
func configureManagedProcess(*exec.Cmd) {}

func signalProcess(cmd *exec.Cmd, _ syscall.Signal) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
