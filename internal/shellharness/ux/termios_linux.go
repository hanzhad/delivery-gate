//go:build linux

package ux

import "syscall"

const ioctlGetTermios = syscall.TCGETS