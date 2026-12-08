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
	"encoding/base64"

	"golang.org/x/crypto/ssh"
)

type SSHPublicKey struct {
	key ssh.PublicKey
}

func ParseSSHAuthorizedKey(authorizedKey []byte) (*SSHPublicKey, error) {
	key, _, _, _, err := ssh.ParseAuthorizedKey(authorizedKey)
	if err != nil {
		return nil, err
	}
	return &SSHPublicKey{key: key}, nil
}

func (k *SSHPublicKey) GetString() string {
	return k.key.Type() + " " + base64.StdEncoding.EncodeToString(k.key.Marshal())
}

type SSHPublicKeys struct {
	keys []ssh.PublicKey
}

func ParseSSHAuthorizedKeys(authorizedKey []byte) *SSHPublicKeys {
	k := new(SSHPublicKeys)
	for len(authorizedKey) > 0 {
		key, _, _, rest, err := ssh.ParseAuthorizedKey(authorizedKey)
		if err != nil {
			break
		}
		k.keys = append(k.keys, key)
		authorizedKey = rest
	}
	return k
}

func (k *SSHPublicKeys) Count() int {
	return len(k.keys)
}

func (k *SSHPublicKeys) GetStringAt(i int) string {
	return k.keys[i].Type() + " " + base64.StdEncoding.EncodeToString(k.keys[i].Marshal())
}
