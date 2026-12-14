package multiplex_test

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
)

// xudpServer starts a server worker for a connection of user and reports the
// user of every flow it dispatches.
func xudpServer(t *testing.T, user *protocol.MemoryUser, dispatched chan string) *buf.Link {
	t.Helper()
	serverLink, peerLink := newLinkPair()
	inbound := &session.Inbound{User: user}
	if user != nil {
		inbound.Source = net.TCPDestination(net.IPAddress([]byte{192, 0, 2, 9}), 40000)
	}
	ctx := session.ContextWithInbound(context.Background(), inbound)
	worker := multiplex.NewServerWorker(ctx, func(ctx context.Context, _ net.Destination, link *buf.Link) error {
		email := "no user"
		if user := session.InboundFromContext(ctx).User; user != nil {
			email = user.Email
		}
		dispatched <- email
		go func() {
			for {
				mb, err := link.Reader.ReadMultiBuffer()
				buf.ReleaseMulti(mb)
				if err != nil {
					return
				}
			}
		}()
		return nil
	}, serverLink)
	t.Cleanup(func() {
		common.Close(peerLink.Writer)
		worker.Close()
	})
	return peerLink
}

// xudpRequest is the frame that opens an XUDP session with globalID.
func xudpRequest(id uint16, globalID [8]byte, payload string) buf.MultiBuffer {
	target := net.UDPDestination(net.IPAddress([]byte{192, 0, 2, 53}), 53)
	frame := buf.New()
	frame.UDP = &target
	common.Must((multiplex.FrameMetadata{
		SessionID: id, SessionStatus: multiplex.SessionStatusNew, Target: target,
		Option: multiplex.OptionData, GlobalID: globalID,
	}).WriteTo(frame))
	common.Must2(frame.Write(binary.BigEndian.AppendUint16(nil, uint16(len(payload)))))
	return buf.MultiBuffer{frame, buf.FromBytes([]byte(payload))}
}

// newGlobalID returns a global ID no earlier run used: flows outlive a test
// in the process-wide map.
func newGlobalID() (id [8]byte) {
	common.Must2(rand.Read(id[:]))
	return id
}

func receiveDispatch(t *testing.T, dispatched chan string) string {
	t.Helper()
	select {
	case email := <-dispatched:
		return email
	case <-time.After(2 * time.Second):
		return ""
	}
}

// vlessUser is a user as a VLESS inbound's validator holds it. Each inbound
// holds a user object of its own.
func vlessUser(email, id string) *protocol.MemoryUser {
	account, err := (&vless.Account{Id: id}).AsAccount()
	common.Must(err)
	return &protocol.MemoryUser{Email: email, Account: account}
}

func TestXUDPFlowBelongsToItsUser(t *testing.T) {
	const aliceID = "11111111-1111-1111-1111-111111111111"
	alice := vlessUser("alice", aliceID)
	bob := vlessUser("bob", "22222222-2222-2222-2222-222222222222")
	globalID := newGlobalID()
	dispatched := make(chan string, 4)

	common.Must(xudpServer(t, alice, dispatched).Writer.WriteMultiBuffer(xudpRequest(1, globalID, "a")))
	if email := receiveDispatch(t, dispatched); email != "alice" {
		t.Fatalf("first flow dispatched for %q, want alice", email)
	}

	// Another user with the same global ID gets a flow of its own.
	common.Must(xudpServer(t, bob, dispatched).Writer.WriteMultiBuffer(xudpRequest(1, globalID, "b")))
	if email := receiveDispatch(t, dispatched); email != "bob" {
		t.Fatalf("bob's request dispatched for %q, want a flow of bob's own", email)
	}

	// The same user reconnecting through another inbound (e.g. via a CDN
	// after the direct connection broke) rebinds its flow.
	common.Must(xudpServer(t, vlessUser("alice", aliceID), dispatched).Writer.WriteMultiBuffer(xudpRequest(1, globalID, "c")))
	select {
	case email := <-dispatched:
		t.Fatalf("alice's reconnection dispatched a new flow for %q, want a rebind", email)
	case <-time.After(500 * time.Millisecond):
	}
}

func TestXUDPFlowWithoutUserBelongsToItsConnection(t *testing.T) {
	globalID := newGlobalID()
	dispatched := make(chan string, 4)

	first := xudpServer(t, nil, dispatched)
	common.Must(first.Writer.WriteMultiBuffer(xudpRequest(1, globalID, "a")))
	if email := receiveDispatch(t, dispatched); email != "no user" {
		t.Fatalf("first flow dispatched for %q", email)
	}

	// Another connection without a user gets a flow of its own.
	common.Must(xudpServer(t, nil, dispatched).Writer.WriteMultiBuffer(xudpRequest(1, globalID, "b")))
	if email := receiveDispatch(t, dispatched); email != "no user" {
		t.Fatal("a request of another connection joined the flow by its global ID")
	}

	// A new session of the same connection rebinds the flow.
	common.Must(first.Writer.WriteMultiBuffer(xudpRequest(2, globalID, "c")))
	select {
	case <-dispatched:
		t.Fatal("a new session of the same connection dispatched a new flow, want a rebind")
	case <-time.After(500 * time.Millisecond):
	}
}
