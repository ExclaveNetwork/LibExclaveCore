//go:build linux

package nat

import (
	"github.com/exclavenetwork/libexclavecore/errors"
)

type errPathObjHolder struct{}

func newError(values ...any) *errors.Error {
	return errors.New(values...).WithPathObj(errPathObjHolder{})
}
