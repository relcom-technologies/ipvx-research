package main

import "syscall"

func selectRead(fd int, set *syscall.FdSet) error {
	return syscall.Select(fd+1, set, nil, nil, &syscall.Timeval{})
}
