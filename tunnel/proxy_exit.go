package tunnel

import (
	"net/netip"

	"github.com/p1neappleXpress/OpenFlux/transport"
)

type proxyExit struct {
	trans transport.Transport
	tun   *TCPTunnel
	allow func(netip.Addr) bool
}

// NewFilteredL4Exit applies allow before opening an outbound TCP or UDP socket.
func NewFilteredL4Exit(trans transport.Transport, allow func(netip.Addr) bool) ExitNode {
	return &proxyExit{trans: trans, allow: allow}
}

func (p *proxyExit) Mode() string { return "proxy" }

func (p *proxyExit) Start() error {
	p.tun = newTCPTunnel(p.trans, true, ExitModeL4, p.allow)
	return nil
}

func (p *proxyExit) Stop() error {
	if p.tun != nil {
		p.tun.Close()
	}
	return nil
}
