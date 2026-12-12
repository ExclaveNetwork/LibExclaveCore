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

package env

// #include <unistd.h>
import "C"
import (
	"os"
	"strings"
	"unsafe"
)

// inspired by https://github.com/chenxiaolong/RSAF/blob/02dd23cf0c0a7c130701de5e0e74be2f22498cbe/rcbridge/envhack/envhack.go
func init() {
	for env := C.environ; *env != nil; env = (**C.char)(unsafe.Add(unsafe.Pointer(env), unsafe.Sizeof(env))) {
		if key, value, ok := strings.Cut(C.GoString(*env), "="); ok {
			os.Setenv(key, value)
		}
	}
}
