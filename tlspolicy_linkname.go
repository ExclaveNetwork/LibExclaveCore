//go:build badlinkname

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

package libexclavecore

import (
	"crypto/fips140"
	"errors"
	_ "unsafe"
)

//go:linkname kexPolicy crypto/tls.kexPolicy
var kexPolicy string

//go:linkname authPolicy crypto/tls.authPolicy
var authPolicy string

func SetTLSPolicy(godebugStr string) error {
	var tlskexValue, tlsauthValue string
	var tlskexSet, tlsauthSet bool
	end := len(godebugStr)
	eq := -1
	for i := end - 1; i >= -1; i-- {
		if i == -1 || godebugStr[i] == ',' {
			if eq >= 0 {
				key, value := godebugStr[i+1:eq], godebugStr[eq+1:end]
				switch key {
				case "tlskex":
					if !tlskexSet {
						for j := 0; j < len(value); j++ {
							if value[j] == '#' {
								value = value[:j]
								break
							}
						}
						tlskexValue = value
						tlskexSet = true
					}
				case "tlsauth":
					if !tlsauthSet {
						for j := 0; j < len(value); j++ {
							if value[j] == '#' {
								value = value[:j]
								break
							}
						}
						tlsauthValue = value
						tlsauthSet = true
					}
				}
			}
			eq = -1
			end = i
		} else if godebugStr[i] == '=' {
			eq = i
		}
	}
	var invalid bool
	if tlskexSet {
		switch tlskexValue {
		case "":
			kexPolicy = "all"
		case "all", "no256ecc", "pq":
			kexPolicy = tlskexValue
		default:
			invalid = true
		}
	}
	if tlsauthSet {
		switch tlsauthValue {
		case "":
			authPolicy = "all"
		case "all", "no256ecc":
			authPolicy = tlsauthValue
		case "pq":
			if fips140.Version() == "v1.0.0" {
				invalid = true
			} else {
				authPolicy = tlsauthValue
			}
		default:
			invalid = true
		}
	}
	if invalid {
		return errors.New("invalid kexPolicy or authPolicy")
	}
	return nil
}
