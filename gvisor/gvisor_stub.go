//go:build !linux

/*
Copyright (C) 2026  dyhkwong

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
	"os"

	"github.com/exclavenetwork/libexclavecore/tun"
)

var _ tun.Tun = (*GVisor)(nil)

type GVisor struct {
}

func New(_, _ int32, _ tun.Handler, _ *os.File, _, _ bool, _ func() bool) (*GVisor, error) {
	panic("unsupported os")
}

func (t *GVisor) Close() error {
	panic("unsupported os")
}
