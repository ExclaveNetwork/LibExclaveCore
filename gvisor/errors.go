//go:build linux

package gvisor

import (
	"github.com/exclavenetwork/libexclavecore/errors"
)

type errPathObjHolder struct{}

func newError(values ...any) *errors.Error {
	return errors.New(values...).WithPathObj(errPathObjHolder{})
}
