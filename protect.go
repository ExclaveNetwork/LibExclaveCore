//go:build linux

/*
Copyright (c) 2024 HystericalDragon <HystericalDragons@proton.me>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

package libexclavecore

import (
	"errors"
	"io"
	"net"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

const (
	protectFailed byte = iota
	protectSuccess
)

func getOneFd(socketFd int) (int, error) {
	buf := make([]byte, unix.CmsgSpace(4))
	_, _, _, _, err := unix.Recvmsg(socketFd, nil, buf, 0)
	if err != nil {
		return 0, err
	}
	msgs, _ := unix.ParseSocketControlMessage(buf)

	if len(msgs) != 1 {
		return 0, errors.New("invalid msgs count: " + strconv.Itoa(len(msgs)))
	}
	fds, _ := unix.ParseUnixRights(&msgs[0])
	if len(fds) != 1 {
		return 0, errors.New("invalid fds count: " + strconv.Itoa(len(fds)))
	}
	return fds[0], nil
}

func protectServer(path string, protector Protector) io.Closer {
	_ = os.Remove(path)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil
	}
	_ = os.Chmod(path, 0o777)
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(conn *net.UnixConn) {
				defer conn.Close()
				rawConn, err := conn.SyscallConn()
				if err != nil {
					return
				}
				var (
					connFd int
					recvFd int
				)
				err = rawConn.Control(func(fd uintptr) {
					connFd = int(fd)
					recvFd, err = getOneFd(connFd)
				})
				if err != nil {
					return
				}
				defer unix.Close(connFd)
				if !protector.Protect(int32(recvFd)) {
					_, _ = conn.Write([]byte{protectFailed})
					return
				}
				_, _ = conn.Write([]byte{protectSuccess})
			}(conn.(*net.UnixConn))
		}
	}()
	return l
}

func protect(path string, fd uintptr) error {
	socketFd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(socketFd)
	if err := unix.Connect(socketFd, &unix.SockaddrUnix{Name: path}); err != nil {
		return err
	}
	msg := []byte{protectSuccess}
	if err := unix.Sendmsg(socketFd, msg, unix.UnixRights(int(fd)), nil, 0); err != nil {
		return err
	}
	n, err := unix.Read(socketFd, msg)
	if err != nil {
		return err
	}
	if n != 1 || msg[0] != protectSuccess {
		return errors.New("failed to protect fd")
	}
	return nil
}
