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

	"golang.org/x/sys/unix"
)

const (
	protectFailed byte = iota
	protectSuccess
)

func handleClientConn(conn *net.UnixConn, protector Protector) {
	defer conn.Close()
	b := make([]byte, 1)
	oob := make([]byte, unix.CmsgSpace(4))
	n, oobn, flags, _, err := conn.ReadMsgUnix(b, oob)
	if err != nil || n != 1 || flags&unix.MSG_CTRUNC != 0 {
		return
	}
	messages, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return
	}
	if len(messages) != 1 {
		for _, message := range messages {
			rights, err := unix.ParseUnixRights(&message)
			if err != nil {
				continue
			}
			for _, right := range rights {
				unix.Close(right)
			}
		}
		return
	}
	rights, err := unix.ParseUnixRights(&messages[0])
	if err != nil {
		return
	}
	if len(rights) != 1 {
		for _, right := range rights {
			unix.Close(right)
		}
		return
	}
	fd := rights[0]
	if protector.Protect(int32(fd)) {
		conn.Write([]byte{protectSuccess})
	} else {
		conn.Write([]byte{protectFailed})
	}
	unix.Close(fd)
}

func protectServer(path string, protector Protector) io.Closer {
	os.Remove(path)
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil
	}
	os.Chmod(path, 0o777)
	go func() {
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			go handleClientConn(conn, protector)
		}
	}()
	return listener
}

func protect(path string, fd int) error {
	socketFd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(socketFd)
	if err := unix.Connect(socketFd, &unix.SockaddrUnix{Name: path}); err != nil {
		return err
	}
	msg := []byte{protectSuccess}
	if err := unix.Sendmsg(socketFd, msg, unix.UnixRights(fd), nil, 0); err != nil {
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
