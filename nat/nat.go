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

package nat

import (
	"net/netip"
	"os"

	"github.com/exclavenetwork/exclave-core/v5/common/buf"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/rawfile"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/exclavenetwork/libexclavecore/tun"
)

var _ tun.Tun = (*systemTun)(nil)

type systemTun struct {
	dev          int
	mtu          int32
	handler      tun.Handler
	addr4        netip.Addr
	addr6        netip.Addr
	enableIPv6   bool
	discardIPv6  func() bool
	discardICMP  bool
	tcpForwarder *tcpForwarder
}

func New(dev, mtu int32, handler tun.Handler, addr4, addr6 netip.Addr, enableIPv6, discardICMP bool, discardIPv6 func() bool) (*systemTun, error) {
	fd, err := unix.Dup(int(dev))
	if err != nil {
		return nil, err
	}
	t := &systemTun{
		dev:         fd,
		mtu:         mtu,
		handler:     handler,
		addr4:       addr4,
		addr6:       addr6,
		enableIPv6:  enableIPv6,
		discardIPv6: discardIPv6,
		discardICMP: discardICMP,
	}
	tcpForwarder, err := newTCPForwarder(t)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	t.tcpForwarder = tcpForwarder
	go t.dispatchLoop()
	return t, nil
}

func (t *systemTun) dispatchLoop() {
	cache := buf.NewWithSize(t.mtu)
	defer func() {
		cache.Release()
	}()
	data := cache.Extend(cache.Cap())
	device := os.NewFile(uintptr(t.dev), "tun")
	for {
		n, err := device.Read(data)
		if err != nil {
			break
		}
		cache.Clear()
		cache.Resize(0, int32(n))
		if t.deliverPacket(cache, data[:n]) {
			cache = buf.NewWithSize(t.mtu)
			data = cache.Extend(cache.Cap())
		}
	}
}

func (t *systemTun) writeRawPacket(pkt *stack.PacketBuffer) tcpip.Error {
	views := pkt.AsSlices()
	iovecs := make([]unix.Iovec, len(views))
	for i, v := range views {
		iovecs[i] = rawfile.IovecFromBytes(v)
	}
	if errno := rawfile.NonBlockingWriteIovec(int(t.dev), iovecs); errno != 0 {
		return tcpip.TranslateErrno(errno)
	}
	return nil
}

func (t *systemTun) writeBuffer(bytes []byte) tcpip.Error {
	if errno := rawfile.NonBlockingWrite(int(t.dev), bytes); errno != 0 {
		return tcpip.TranslateErrno(errno)
	}
	return nil
}

func (t *systemTun) deliverPacket(cache *buf.Buffer, packet []byte) bool {
	switch header.IPVersion(packet) {
	case header.IPv4Version:
		ipHdr := header.IPv4(packet)
		if !ipHdr.IsValid(len(packet)) {
			return false
		}
		switch ipHdr.TransportProtocol() {
		case header.TCPProtocolNumber:
			t.tcpForwarder.processIPv4(ipHdr, ipHdr.Payload())
		case header.UDPProtocolNumber:
			t.processIPv4UDP(cache, ipHdr, ipHdr.Payload())
			return true
		case header.ICMPv4ProtocolNumber:
			if t.discardICMP {
				newError("discarded ICMP to ", ipHdr.DestinationAddress()).AtInfo().WriteToLog()
				return false
			}
			t.processICMPv4(ipHdr, ipHdr.Payload())
		}
	case header.IPv6Version:
		ipHdr := header.IPv6(packet)
		if !ipHdr.IsValid(len(packet)) {
			return false
		}
		discardIPv6 := false
		if t.discardIPv6 != nil {
			discardIPv6 = t.discardIPv6()
		}
		transportProtocol, _ := ipHdr.TryParseTransportProtocol()
		switch transportProtocol {
		case header.TCPProtocolNumber:
			if discardIPv6 {
				newError("discarded IPv6 to ", ipHdr.DestinationAddress()).AtInfo().WriteToLog()
				return false
			}
			t.tcpForwarder.processIPv6(ipHdr, ipHdr.Payload())
		case header.UDPProtocolNumber:
			if discardIPv6 {
				newError("discarded IPv6 to ", ipHdr.DestinationAddress()).AtInfo().WriteToLog()
				return true
			}
			t.processIPv6UDP(cache, ipHdr, ipHdr.Payload())
			return true
		case header.ICMPv6ProtocolNumber:
			if t.discardICMP {
				newError("discarded ICMPv6 to ", ipHdr.DestinationAddress()).AtInfo().WriteToLog()
				return false
			}
			if discardIPv6 {
				newError("discarded IPv6 to ", ipHdr.DestinationAddress()).AtInfo().WriteToLog()
				return false
			}
			t.processICMPv6(ipHdr, ipHdr.Payload())
		default:
			if discardIPv6 {
				newError("discarded IPv6").AtInfo().WriteToLog()
				return false
			}
		}
	}
	return false
}

func (t *systemTun) Close() error {
	t.tcpForwarder.Close()
	unix.Close(t.dev)
	return nil
}
