//go:build linux

/*
Copyright (C) 2021 by nekohasekai <contact-sagernet@sekai.icu>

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
	"context"
	"net"
	"syscall"

	"github.com/exclavenetwork/exclave-core/v5/common/errors"
	v2rayNet "github.com/exclavenetwork/exclave-core/v5/common/net"
	"github.com/exclavenetwork/exclave-core/v5/features/dns"
	"github.com/exclavenetwork/exclave-core/v5/transport/internet"
)

type Protector interface {
	Protect(fd int32) bool
}

type noopProtector struct{}

func (n *noopProtector) Protect(_ int32) bool {
	return true
}

var errProtectFailed = errors.New("protect failed")

var _ internet.SystemDialer = (*protectedDialer)(nil)

type protectedDialer struct {
	protector Protector
	resolver  func(domain string) ([]net.IP, error)
}

func (d *protectedDialer) Dial(ctx context.Context, src v2rayNet.Address, dest v2rayNet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	if dest.Network == v2rayNet.Network_Unknown || dest.Network == v2rayNet.Network_UNIX || dest.Address == nil {
		return nil, errors.New("invalid destination")
	}
	if dest.Address.Family().IsDomain() {
		ips, err := d.resolver(dest.Address.Domain())
		if err == nil && len(ips) == 0 {
			err = dns.ErrEmptyResponse
		}
		if err != nil {
			return nil, err
		}
		dest.Address = v2rayNet.IPAddress(ips[0])
	}
	return d.dial(ctx, src, dest, sockopt)
}

func (d *protectedDialer) dial(ctx context.Context, src v2rayNet.Address, dest v2rayNet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	switch dest.Network {
	case v2rayNet.Network_TCP:
		var network string
		if dest.Address.Family().IsIPv4() {
			network = "tcp4"
		} else {
			network = "tcp6"
		}
		dialer := &net.Dialer{
			Control: func(_, _ string, rawConn syscall.RawConn) error {
				var protectSuccess bool
				err := rawConn.Control(func(fd uintptr) {
					protectSuccess = d.protector.Protect(int32(fd))
					if sockopt != nil {
						internet.ApplySockopt(network, dest.NetAddr(), fd, sockopt)
					}
				})
				if !protectSuccess {
					return errProtectFailed
				}
				return err
			},
		}
		return dialer.DialContext(ctx, network, dest.NetAddr())
	case v2rayNet.Network_UDP:
		if src == nil || src == v2rayNet.AnyIP || src == v2rayNet.AnyIPv6 {
			src = v2rayNet.AnyIPv6
		}
		var network string
		if dest.Address.Family().IsIPv4() {
			network = "udp4"
		} else {
			network = "udp6"
		}
		listener := &net.ListenConfig{
			Control: func(_, _ string, rawConn syscall.RawConn) error {
				var protectSuccess bool
				err := rawConn.Control(func(fd uintptr) {
					protectSuccess = d.protector.Protect(int32(fd))
					if sockopt != nil {
						internet.ApplySockopt(network, net.JoinHostPort(src.IP().String(), "0"), fd, sockopt)
					}
				})
				if !protectSuccess {
					return errProtectFailed
				}
				return err
			},
		}
		packetConn, err := listener.ListenPacket(ctx, network, ":0")
		if err != nil {
			return nil, err
		}
		destAddr, err := net.ResolveUDPAddr(network, dest.NetAddr())
		if err != nil {
			packetConn.Close()
			return nil, err
		}
		return &internet.PacketConnWrapper{
			Conn: packetConn,
			Dest: destAddr,
		}, nil
	default:
		panic("invalid network")
	}
}
