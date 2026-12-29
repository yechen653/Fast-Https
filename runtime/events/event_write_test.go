package events

import (
	"errors"
	"fast-https/core"
	"fast-https/runtime/response"
	"io"
	"net"
	"testing"
	"time"
)

type zeroWriteConn struct {
	net.Conn
}

func (zeroWriteConn) Write([]byte) (int, error)         { return 0, nil }
func (zeroWriteConn) SetWriteDeadline(time.Time) error  { return nil }
func (zeroWriteConn) RemoteAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234} }

func TestEventWriteGuardsZeroProgressSpin(t *testing.T) {
	ev := core.NewEvent(nil, zeroWriteConn{})
	ev.Reuse = true
	ev.RR.Res = response.ResponseInit()
	ev.RR.Res.SetFirstLine(200, "OK")
	ev.RR.Res.SetBody([]byte("hello"))

	err := EventWrite(ev, nil)
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected io.ErrShortWrite on zero-byte write, got %v", err)
	}
	if ev.Reuse {
		t.Fatal("expected ev.Reuse=false after zero-byte write error")
	}
}
