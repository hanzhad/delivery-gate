//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package ux

import "syscall"

const ioctlGetTermios = syscall.TIOCGETA