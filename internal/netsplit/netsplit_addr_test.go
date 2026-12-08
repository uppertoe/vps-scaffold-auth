package netsplit

import (
	"net"
	"net/netip"
	"testing"
)

// fakeAddr is a net.Addr with a fixed text.
type fakeAddr string

func (a fakeAddr) Network() string { return "tcp" }
func (a fakeAddr) String() string  { return string(a) }

// fakeConn is a connection with chosen local and remote addresses.
type fakeConn struct {
	net.Conn
	local, remote net.Addr
	closed        bool
}

func (c *fakeConn) LocalAddr() net.Addr  { return c.local }
func (c *fakeConn) RemoteAddr() net.Addr { return c.remote }
func (c *fakeConn) Close() error         { c.closed = true; return nil }

// queueListener hands out its connections in order, then fails.
type queueListener struct {
	net.Listener
	conns []net.Conn
}

func (l *queueListener) Accept() (net.Conn, error) {
	if len(l.conns) == 0 {
		return nil, net.ErrClosed
	}
	c := l.conns[0]
	l.conns = l.conns[1:]
	return c, nil
}

// The set matches the connection's local address in the form an address of
// either family is written: an IPv4 address written as IPv4-mapped IPv6, as a
// dual-stack socket may report it, is the members address it maps.
func TestSetHasMatchesAMappedLocalAddress(t *testing.T) {
	s := NewSet([]netip.Addr{netip.MustParseAddr("172.20.0.2")})
	for _, local := range []string{"172.20.0.2:8080", "[::ffff:172.20.0.2]:8080"} {
		if !s.Has(fakeAddr(local)) {
			t.Errorf("local address %s was not matched to the members address", local)
		}
	}
	if s.Has(fakeAddr("172.20.0.3:8080")) {
		t.Error("another address was matched")
	}
}

// The public listener decides by the address the connection arrived on, not
// by the address it came from: a client may sit at an address that is also a
// members address without having come in on that network, and a connection
// that arrived on a members address is refused whoever sent it.
func TestRefusingDecidesByTheLocalAddress(t *testing.T) {
	members := NewSet(addrs("172.20.0.2"))
	// Arrived on the public network, from a client whose address is a members address.
	fromMembersAddr := &fakeConn{local: fakeAddr("172.19.0.4:8080"), remote: fakeAddr("172.20.0.2:5555")}
	// Arrived on the members network, from an ordinary client address.
	onMembersNet := &fakeConn{local: fakeAddr("172.20.0.2:8080"), remote: fakeAddr("203.0.113.9:5555")}
	l := Refusing(&queueListener{conns: []net.Conn{onMembersNet, fromMembersAddr}}, members)
	got, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if got != net.Conn(fromMembersAddr) {
		t.Fatal("the connection that arrived on the public network was not the one served")
	}
	if !onMembersNet.closed {
		t.Error("the connection that arrived on a members address was not closed")
	}
	if fromMembersAddr.closed {
		t.Error("a connection that arrived on the public network was closed because of its remote address")
	}
}
