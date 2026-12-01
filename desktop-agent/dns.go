package main

import (
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

const probeName = "focus-local-health.invalid."

type proxy struct {
	servers   []*dns.Server
	filtering atomic.Bool
}

// Bind all sockets before touching adapter DNS. Every listener is loopback-only.
func startProxy(upstreams []string, cache *policyCache, tick func() time.Duration) (*proxy, error) {
	p := &proxy{}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		var activeCache *policyCache
		if p.filtering.Load() {
			activeCache = cache
		}
		reply := dnsReply(req, upstreams, activeCache, tick())
		if _, tcp := w.RemoteAddr().(*net.TCPAddr); !tcp {
			size := uint16(dns.MinMsgSize)
			if edns := req.IsEdns0(); edns != nil {
				size = max(size, min(edns.UDPSize(), 1232))
			}
			reply.Truncate(int(size))
		}
		_ = w.WriteMsg(reply)
	})
	for _, host := range []string{"127.0.0.1", "::1"} {
		address := net.JoinHostPort(host, "53")
		udp, err := net.ListenPacket("udp", address)
		if err != nil {
			p.close()
			return nil, err
		}
		tcp, err := net.Listen("tcp", address)
		if err != nil {
			_ = udp.Close()
			p.close()
			return nil, err
		}
		p.servers = append(p.servers,
			&dns.Server{PacketConn: udp, Handler: handler},
			&dns.Server{Listener: tcp, Handler: handler},
		)
	}
	for _, server := range p.servers {
		ready := make(chan struct{})
		server.NotifyStartedFunc = func() { close(ready) }
		go func(s *dns.Server) { _ = s.ActivateAndServe() }(server)
		<-ready
	}
	return p, nil
}

func (p *proxy) close() {
	for _, server := range p.servers {
		if err := server.Shutdown(); err != nil {
			if server.Listener != nil {
				_ = server.Listener.Close()
			}
			if server.PacketConn != nil {
				_ = server.PacketConn.Close()
			}
		}
	}
}

func dnsReply(req *dns.Msg, upstreams []string, cache *policyCache, tick time.Duration) *dns.Msg {
	reply := new(dns.Msg)
	reply.SetReply(req)
	reply.RecursionAvailable = true
	if req.Opcode != dns.OpcodeQuery || len(req.Question) != 1 {
		reply.Rcode = dns.RcodeFormatError
		return reply
	}
	q := req.Question[0]
	if q.Name == probeName && q.Qtype == dns.TypeTXT {
		reply.Answer = []dns.RR{&dns.TXT{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET},
			Txt: []string{"focus-local"},
		}}
		return reply
	}
	if cache != nil {
		if policy, active := cache.active(tick); active && blocked(q.Name, policy.Rules) {
			// No SOA is supplied. This avoids advertising a long negative-cache TTL.
			reply.Rcode = dns.RcodeNameError
			return reply
		}
	}
	if answer, err := forward(req, upstreams); err == nil {
		return answer
	}
	reply.Rcode = dns.RcodeServerFailure
	return reply
}

func forward(req *dns.Msg, upstreams []string) (*dns.Msg, error) {
	for _, upstream := range upstreams {
		address := net.JoinHostPort(upstream, "53")
		client := dns.Client{Net: "udp", Timeout: 900 * time.Millisecond, UDPSize: 4096}
		reply, _, err := client.Exchange(req, address)
		if err == nil && reply.Truncated {
			client.Net = "tcp"
			reply, _, err = client.Exchange(req, address)
		}
		if err == nil && reply.Response && reply.Rcode != dns.RcodeServerFailure && reply.Rcode != dns.RcodeRefused {
			return reply, nil
		}
	}
	return nil, errors.New("upstream resolution failed")
}
