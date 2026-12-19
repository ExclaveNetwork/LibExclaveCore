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

package gvisor

import (
	"errors"
	"math"
	"os"
	"sync"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/fdbased"
	"gvisor.dev/gvisor/pkg/tcpip/link/sniffer"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/exclavenetwork/libexclavecore/tun"
)

func init() {
	fdbased.BufConfig = []int{128, 2048, 16384, 65536}
}

var _ tun.Tun = (*gVisor)(nil)

type gVisor struct {
	dev      int
	endpoint stack.LinkEndpoint
	stack    *stack.Stack
	pcap     *pcapFileWrapper
}

const defaultNIC tcpip.NICID = 0x01

func New(dev, mtu int32, handler tun.Handler, pcapFile *os.File, enableIPv6, discardICMP bool, discardIPv6 func() bool) (*gVisor, error) {
	fd, err := unix.Dup(int(dev))
	if err != nil {
		return nil, err
	}
	var endpoint stack.LinkEndpoint
	endpoint, err = fdbased.New(&fdbased.Options{
		FDs:               []int{fd},
		MTU:               uint32(mtu),
		RXChecksumOffload: true,
	})
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	var pcap *pcapFileWrapper
	if pcapFile != nil {
		pcap = &pcapFileWrapper{file: pcapFile}
		endpoint, err = sniffer.NewWithWriter(endpoint, pcap, math.MaxUint32)
		if err != nil {
			unix.Close(fd)
			return nil, err
		}
	}
	var o stack.Options
	if enableIPv6 {
		o = stack.Options{
			NetworkProtocols: []stack.NetworkProtocolFactory{
				ipv4.NewProtocol,
				ipv6.NewProtocol,
			},
			TransportProtocols: []stack.TransportProtocolFactory{
				tcp.NewProtocol,
				udp.NewProtocol,
				icmp.NewProtocol4,
				icmp.NewProtocol6,
			},
		}
	} else {
		o = stack.Options{
			NetworkProtocols: []stack.NetworkProtocolFactory{
				ipv4.NewProtocol,
			},
			TransportProtocols: []stack.TransportProtocolFactory{
				tcp.NewProtocol,
				udp.NewProtocol,
				icmp.NewProtocol4,
			},
		}
	}
	s := stack.New(o)
	s.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         defaultNIC,
		},
		{
			Destination: header.IPv6EmptySubnet,
			NIC:         defaultNIC,
		},
	})

	s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     tcp.MinBufferSize,
		Default: tcp.DefaultReceiveBufferSize,
		Max:     tcp.MaxBufferSize,
	})
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPSendBufferSizeRangeOption{
		Min:     tcp.MinBufferSize,
		Default: tcp.DefaultSendBufferSize,
		Max:     tcp.MaxBufferSize,
	})

	sOpt := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sOpt)

	mOpt := tcpip.TCPModerateReceiveBufferOption(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &mOpt)

	gTcpHandler(s, handler)
	gUdpHandler(s, handler)

	s.SetTransportProtocolHandler(icmp.ProtocolNumber4, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		// workaround https://github.com/google/gvisor/commit/868dfbce4fd59f03145e2bc5ac0b585917c371fa
		// This change makes it impossible to restore the old behavior without reimplementing ICMP in a custom handler.
		hdr := header.ICMPv4(pkt.TransportHeader().Slice())
		if hdr.Type() != header.ICMPv4Echo {
			return false
		}
		ipHdr := header.IPv4(pkt.NetworkHeader().Slice())
		sourceAddress := ipHdr.SourceAddress()
		ipHdr.SetSourceAddress(ipHdr.DestinationAddress())
		ipHdr.SetDestinationAddress(sourceAddress)
		ipHdr.SetChecksum(0)
		ipHdr.SetChecksum(^ipHdr.CalculateChecksum())
		hdr.SetType(header.ICMPv4EchoReply)
		hdr.SetChecksum(0)
		hdr.SetChecksum(header.ICMPv4Checksum(hdr, pkt.Data().Checksum()))
		var pkts stack.PacketBufferList
		pkts.PushBack(pkt)
		_, err := endpoint.WritePackets(pkts)
		if err != nil {
			return false
		}
		return true
	})

	if discardIPv6 != nil || discardICMP {
		endpoint = &linkEndpointWithDiscard{
			LinkEndpoint: endpoint,
			discardIPv6:  discardIPv6,
			discardICMP:  discardICMP,
		}
	}

	if err := s.CreateNIC(defaultNIC, endpoint); err != nil {
		unix.Close(fd)
		return nil, errors.New(err.String())
	}
	if err := s.SetSpoofing(defaultNIC, true); err != nil {
		unix.Close(fd)
		return nil, errors.New(err.String())
	}
	if err := s.SetPromiscuousMode(defaultNIC, true); err != nil {
		unix.Close(fd)
		return nil, errors.New(err.String())
	}
	return &gVisor{
		dev:      fd,
		endpoint: endpoint,
		stack:    s,
		pcap:     pcap,
	}, nil
}

func (t *gVisor) Close() error {
	t.endpoint.Attach(nil)
	t.stack.Close()
	for _, endpoint := range t.stack.CleanupEndpoints() {
		endpoint.Abort()
	}
	unix.Close(t.dev)
	if t.pcap != nil {
		t.pcap.close()
	}
	return nil
}

type pcapFileWrapper struct {
	file   *os.File
	mu     sync.Mutex
	closed bool
}

func (f *pcapFileWrapper) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, os.ErrClosed
	}
	return f.file.Write(p)
}

func (f *pcapFileWrapper) close() {
	go func() {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()
		f.file.Close()
	}()
}
