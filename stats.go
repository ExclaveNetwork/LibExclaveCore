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
	"net"
	"sync/atomic"
)

type AppStats struct {
	Uid          int32
	TcpConn      int64
	UdpConn      int64
	TcpConnTotal int64
	UdpConnTotal int64

	Uplink        int64
	Downlink      int64
	UplinkTotal   int64
	DownlinkTotal int64

	DeactivateAt int64
}

type appStats struct {
	tcpConn      atomic.Int64
	udpConn      atomic.Int64
	tcpConnTotal atomic.Int64
	udpConnTotal atomic.Int64

	uplink        atomic.Int64
	downlink      atomic.Int64
	uplinkTotal   atomic.Int64
	downlinkTotal atomic.Int64

	deactivateAt atomic.Int64
}

type TrafficListener interface {
	UpdateStats(t *AppStats)
}

func (t *Tun2ray) GetTrafficStatsEnabled() bool {
	return t.trafficStats
}

func (t *Tun2ray) ResetAppTraffics() {
	if !t.trafficStats {
		return
	}

	var toDel []int32
	t.appStats.Range(func(key, value any) bool {
		uid := key.(int32)
		toDel = append(toDel, uid)
		return true
	})
	for _, uid := range toDel {
		t.appStats.Delete(uid)
	}
}

func (t *Tun2ray) ReadAppTraffics(listener TrafficListener) error {
	if !t.trafficStats {
		return nil
	}

	var stats []*AppStats

	t.appStats.Range(func(key, value any) bool {
		uid := key.(int32)
		stat := value.(*appStats)
		export := &AppStats{
			Uid:          uid,
			TcpConn:      stat.tcpConn.Load(),
			UdpConn:      stat.udpConn.Load(),
			TcpConnTotal: stat.tcpConnTotal.Load(),
			UdpConnTotal: stat.udpConnTotal.Load(),
			DeactivateAt: stat.deactivateAt.Load(),
		}

		uplink := stat.uplink.Swap(0)
		uplinkTotal := stat.uplinkTotal.Add(uplink)
		export.Uplink = uplink
		export.UplinkTotal = uplinkTotal

		downlink := stat.downlink.Swap(0)
		downlinkTotal := stat.downlinkTotal.Add(downlink)
		export.Downlink = downlink
		export.DownlinkTotal = downlinkTotal

		stats = append(stats, export)
		return true
	})

	for _, stat := range stats {
		listener.UpdateStats(stat)
	}

	return nil
}

type statsConn struct {
	net.Conn
	uplink   *atomic.Int64
	downlink *atomic.Int64
}

func (c *statsConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == nil {
		c.uplink.Add(int64(n))
	}
	return n, err
}

func (c *statsConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err == nil {
		c.downlink.Add(int64(n))
	}
	return n, err
}

type statsPacketConn struct {
	net.PacketConn
	uplink   *atomic.Int64
	downlink *atomic.Int64
}

func (c *statsPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		c.downlink.Add(int64(n))
	}
	return n, addr, err
}

func (c *statsPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if err == nil {
		c.uplink.Add(int64(n))
	}
	return n, err
}
