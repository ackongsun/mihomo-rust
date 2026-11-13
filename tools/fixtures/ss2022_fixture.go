// Standalone test fixture using the pinned public Go SS2022 implementation.
// It is not a mihomo CLI server. Only synthetic private config and loopback
// traffic are accepted; no crypto is implemented or modified here.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	SS "github.com/metacubex/sing-shadowsocks"
	S "github.com/metacubex/sing-shadowsocks/shadowaead_2022"
	"github.com/metacubex/sing/common/buf"
	M "github.com/metacubex/sing/common/metadata"
	N "github.com/metacubex/sing/common/network"
)

const (
	maxActive = 64
	// The public NAT channel holds 64 packets. At most 64 ingress packets per
	// node means its unconditional enqueue cannot block even during shutdown.
	maxPackets  = 64
	maxTransfer = 262144
	// Public server UDP writes may prepend 900 bytes of DNS padding.
	headroom     = 1280
	bufferSize   = 65536 + headroom
	socketBuffer = 131072
)

type configuration struct {
	Method string   `json:"method"`
	Keys   []string `json:"keys"`
	Ready  string   `json:"ready"`
}

type owner struct {
	ctx     context.Context
	mu      sync.Mutex
	closing bool
	active  map[io.Closer]struct{}
	wg      sync.WaitGroup
}

func (o *owner) begin(c io.Closer) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closing || len(o.active) >= maxActive {
		_ = c.Close()
		return false
	}
	o.active[c] = struct{}{}
	o.wg.Add(1)
	return true
}

func (o *owner) end(c io.Closer) {
	_ = c.Close()
	o.mu.Lock()
	delete(o.active, c)
	o.mu.Unlock()
	o.wg.Done()
}

func (o *owner) stop() {
	o.mu.Lock()
	o.closing = true
	for c := range o.active {
		_ = c.Close()
	}
	o.mu.Unlock()
	o.wg.Wait()
}

func target(address M.Socksaddr) (M.Socksaddr, error) {
	if address.Fqdn == "localhost" {
		address = M.Socksaddr{Addr: netip.MustParseAddr("127.0.0.1"), Port: address.Port}
	}
	if !address.Addr.IsValid() || !address.Addr.IsLoopback() || address.Port == 0 {
		return M.Socksaddr{}, errors.New("fixture target must be loopback")
	}
	return address, nil
}

func (o *owner) NewError(context.Context, error) {} // Never emit keys or packet data.

func (o *owner) NewConnection(ctx context.Context, incoming net.Conn, metadata M.Metadata) error {
	destination, err := target(metadata.Destination)
	if err != nil {
		return err
	}
	upstream, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "tcp", destination.String())
	if err != nil {
		return err
	}
	if !o.begin(upstream) {
		return net.ErrClosed
	}
	defer o.end(upstream)
	deadline := time.Now().Add(8 * time.Second)
	_ = incoming.SetDeadline(deadline)
	_ = upstream.SetDeadline(deadline)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.CopyBuffer(upstream, io.LimitReader(incoming, maxTransfer), make([]byte, 16384))
		_ = N.CloseWrite(upstream)
	}()
	_, _ = io.CopyBuffer(incoming, io.LimitReader(upstream, maxTransfer), make([]byte, 16384))
	_ = N.CloseWrite(incoming)
	_ = incoming.SetReadDeadline(time.Now())
	<-done
	return nil
}

// NewPacketConnection is called by the public library's NAT service. Each
// admitted session owns one socket, two fixed-size buffers, and one joined
// reader goroutine. All targets and received peers must remain loopback.
func (o *owner) NewPacketConnection(ctx context.Context, incoming N.PacketConn, metadata M.Metadata) error {
	if !o.begin(incoming) {
		return net.ErrClosed
	}
	defer o.end(incoming)
	upstream, err := net.ListenUDP("udp", nil)
	if err != nil {
		return err
	}
	if !o.begin(upstream) {
		return net.ErrClosed
	}
	defer o.end(upstream)
	if err = configureUDP(upstream); err != nil {
		return err
	}
	_ = upstream.SetDeadline(time.Now().Add(8 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		storage := make([]byte, bufferSize)
		for count := 0; count < maxPackets; count++ {
			n, peer, readErr := upstream.ReadFromUDPAddrPort(storage[headroom:])
			if readErr != nil {
				return
			}
			if !peer.Addr().IsLoopback() {
				continue
			}
			packet := buf.NewSize(bufferSize)
			packet.Resize(headroom, 0)
			_, _ = packet.Write(storage[headroom : headroom+n])
			if writeErr := incoming.WritePacket(packet, M.Socksaddr{Addr: peer.Addr().Unmap(), Port: peer.Port()}); writeErr != nil {
				return
			}
		}
	}()
	defer func() { _ = upstream.Close(); <-done }()
	reader, ok := incoming.(N.PacketReadWaiter)
	if !ok {
		return errors.New("public fixture NAT lacks packet read waiter")
	}
	reader.InitializeReadWaiter(N.ReadWaitOptions{})
	for count := 0; count < maxPackets; count++ {
		_ = incoming.SetReadDeadline(time.Now().Add(2 * time.Second))
		// ReadPacket's generic io.Reader fallback turns empty datagrams into
		// EOF. The public NAT waiter transfers the actual packet, including an
		// empty payload, without a fixed default receive buffer or extra copy.
		packet, destination, readErr := reader.WaitReadPacket()
		if readErr != nil {
			return readErr
		}
		destination, err = target(destination)
		if err != nil {
			packet.Release()
			return err
		}
		_, err = upstream.WriteToUDPAddrPort(packet.Bytes(), destination.AddrPort())
		packet.Release()
		if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-o.ctx.Done():
			return o.ctx.Err()
		default:
		}
	}
	return errors.New("fixture packet admission bound reached")
}

type packetSocket struct{ *net.UDPConn }

func (p packetSocket) ReadPacket(packet *buf.Buffer) (M.Socksaddr, error) {
	n, peer, err := p.ReadFromUDPAddrPort(packet.FreeBytes())
	if err != nil {
		return M.Socksaddr{}, err
	}
	packet.Extend(n)
	return M.Socksaddr{Addr: peer.Addr().Unmap(), Port: peer.Port()}, nil
}

func (p packetSocket) WritePacket(packet *buf.Buffer, destination M.Socksaddr) error {
	defer packet.Release()
	_ = p.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err := p.WriteToUDPAddrPort(packet.Bytes(), destination.AddrPort())
	return err
}

type node struct {
	tcp     net.Listener
	udp     *net.UDPConn
	service SS.Service
	wg      sync.WaitGroup
	packets atomic.Uint32
}

func configureUDP(socket *net.UDPConn) error {
	if err := socket.SetWriteBuffer(socketBuffer); err != nil {
		return err
	}
	return socket.SetReadBuffer(socketBuffer)
}

func openNode() (*node, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	address := listener.Addr().(*net.TCPAddr)
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: address.IP, Port: address.Port})
	if err != nil {
		_ = listener.Close()
		return nil, err
	}
	if err = configureUDP(socket); err != nil {
		_ = listener.Close()
		_ = socket.Close()
		return nil, err
	}
	return &node{tcp: listener, udp: socket}, nil
}

func (n *node) start(o *owner) {
	n.wg.Add(2)
	go func() {
		defer n.wg.Done()
		for {
			incoming, err := n.tcp.Accept()
			if err != nil {
				return
			}
			if !o.begin(incoming) {
				continue
			}
			go func() {
				defer o.end(incoming)
				_ = incoming.SetDeadline(time.Now().Add(8 * time.Second))
				_ = n.service.NewConnection(o.ctx, incoming, M.Metadata{Source: M.SocksaddrFromNet(incoming.RemoteAddr())})
			}()
		}
	}()
	go func() {
		defer n.wg.Done()
		storage := make([]byte, 65536)
		for {
			number, peer, err := n.udp.ReadFromUDPAddrPort(storage)
			if err != nil {
				return
			}
			if !peer.Addr().IsLoopback() || number < 50 {
				continue
			}
			if n.packets.Add(1) > maxPackets {
				return
			}
			packet := buf.NewSize(bufferSize)
			packet.Resize(headroom, 0)
			_, _ = packet.Write(storage[:number])
			if err := n.service.NewPacket(o.ctx, packetSocket{n.udp}, packet,
				M.Metadata{Source: M.Socksaddr{Addr: peer.Addr().Unmap(), Port: peer.Port()}}); err != nil {
				packet.Release()
			}
		}
	}()
}

func run(configPath string) error {
	info, err := os.Stat(configPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return errors.New("fixture config must be private")
	}
	file, err := os.Open(configPath)
	if err != nil {
		return err
	}
	defer file.Close()
	var config configuration
	decoder := json.NewDecoder(io.LimitReader(file, 8192))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&config); err != nil {
		return errors.New("invalid fixture configuration")
	}
	length := 32
	switch config.Method {
	case "2022-blake3-aes-128-gcm":
		length = 16
	case "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
	default:
		return errors.New("unsupported fixture method")
	}
	if len(config.Keys) < 1 || len(config.Keys) > 8 || (config.Method == "2022-blake3-chacha20-poly1305" && len(config.Keys) != 1) {
		return errors.New("invalid fixture chain")
	}
	keys := make([][]byte, len(config.Keys))
	for index, password := range config.Keys {
		keys[index], err = base64.StdEncoding.Strict().DecodeString(password)
		if err != nil || len(keys[index]) != length {
			return errors.New("invalid fixture key")
		}
	}
	if filepath.Dir(config.Ready) != filepath.Dir(configPath) || filepath.Base(config.Ready) != "ready.json" {
		return errors.New("fixture ready path must be private")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	o := &owner{ctx: ctx, active: make(map[io.Closer]struct{})}
	nodes := make([]*node, 0, len(keys))
	defer func() {
		cancel()
		for _, n := range nodes {
			_ = n.tcp.Close()
			_ = n.udp.Close()
		}
		for _, n := range nodes {
			n.wg.Wait()
		}
		o.stop()
	}()
	for range keys {
		n, openErr := openNode()
		if openErr != nil {
			return openErr
		}
		nodes = append(nodes, n)
	}
	last := len(nodes) - 1
	nodes[last].service, err = S.NewService(config.Method, keys[last], 2, o, nil)
	if err != nil {
		return errors.New("fixture leaf initialization failed")
	}
	for index := last - 1; index >= 0; index-- {
		relay, relayErr := S.NewRelayService[int](config.Method, keys[index], 2, o)
		if relayErr != nil {
			return errors.New("fixture relay initialization failed")
		}
		next := M.SocksaddrFromNet(nodes[index+1].tcp.Addr())
		if err = relay.UpdateUsers([]int{0}, [][]byte{keys[index+1]}, []M.Socksaddr{next}); err != nil {
			return errors.New("fixture identity initialization failed")
		}
		nodes[index].service = relay
	}
	for _, n := range nodes {
		n.start(o)
	}
	ready, err := json.Marshal(map[string]int{"port": nodes[0].tcp.Addr().(*net.TCPAddr).Port, "key_count": len(keys)})
	if err != nil {
		return err
	}
	if err = os.WriteFile(config.Ready, ready, 0600); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func main() {
	config := flag.String("config", "", "private synthetic JSON configuration")
	flag.Parse()
	if *config == "" || run(*config) != nil {
		// Fixed diagnostics only: library errors may include peer/key material.
		_, _ = os.Stderr.WriteString("SS2022 fixture failed\n")
		os.Exit(1)
	}
}
