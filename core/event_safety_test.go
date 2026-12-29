package core

import (
	"fmt"
	"testing"
)

type stubTimeoutErr struct{}

func (stubTimeoutErr) Error() string   { return "i/o timeout" }
func (stubTimeoutErr) Timeout() bool   { return true }
func (stubTimeoutErr) Temporary() bool { return true }

func TestCheckIfTimeOutMatchesWrappedNetError(t *testing.T) {
	ev := NewEvent(nil, nil)
	wrapped := fmt.Errorf("read failed: %w", stubTimeoutErr{})
	if !ev.CheckIfTimeOut(wrapped) {
		t.Fatal("CheckIfTimeOut must recognize wrapped net.Error timeouts via errors.As")
	}
}

func TestWriteResponseNilEventWriteReturnsError(t *testing.T) {
	ev := NewEvent(nil, nil)
	if err := ev.WriteResponse(nil); err == nil {
		t.Fatal("WriteResponse must return error instead of panicking when EventWrite is nil")
	}
}
