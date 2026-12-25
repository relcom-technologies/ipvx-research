package main

import "syscall"

func selectRead(fd int, set *syscall.FdSet) error {
	_, err := syscall.Select(fd+1, set, nil, nil, &syscall.Timeval{})
	return err
}
