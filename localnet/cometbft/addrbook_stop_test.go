package pex

import (
	"path/filepath"
	"testing"
	"testing/synctest"

	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/p2p"
)

// Gate the actual save routine after it has taken the lock, before any IO.
type gatedBookLog struct {
	log.Logger
	writing chan struct{}
	release chan struct{}
}

func (l *gatedBookLog) Info(msg string, fields ...any) {
	if msg == "Saving AddrBook to file" {
		close(l.writing)
		<-l.release
	}
}

func TestDiscoveryShutdownWaitsForAddressBook(t *testing.T) {
	path := filepath.Join(t.TempDir(), "addrbook.json")
	synctest.Test(t, func(t *testing.T) {
		book := NewAddrBook(path, false)
		gate := &gatedBookLog{log.NewNopLogger(), make(chan struct{}), make(chan struct{})}
		book.SetLogger(gate)
		if err := book.Start(); err != nil {
			t.Fatal(err)
		}
		addr, err := p2p.NewNetAddressString("0123456789abcdef0123456789abcdef01234567@192.0.2.50:26656")
		if err != nil {
			t.Fatal(err)
		}
		if err = book.AddAddress(addr, addr); err != nil {
			t.Fatal(err)
		}
		stopped := make(chan error, 1)
		go func() { stopped <- book.Stop() }()
		<-gate.writing
		synctest.Wait()
		select {
		case err := <-stopped:
			t.Errorf("Stop returned (%v) before the final address book save", err)
			close(gate.release)
			book.(*addrBook).Wait()
			return
		default:
		}
		close(gate.release)
		if err = <-stopped; err != nil {
			t.Fatal(err)
		}
		restored := NewAddrBook(path, false)
		if err = restored.Start(); err != nil {
			t.Fatal(err)
		}
		if !restored.HasAddress(addr) {
			t.Error("newly learned peer missing on restart")
		}
		if err = restored.Stop(); err != nil {
			t.Fatal(err)
		}
	})
}
