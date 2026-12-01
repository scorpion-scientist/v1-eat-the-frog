package main

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestPolicyDeadlineAndRevision(t *testing.T) {
	cache := &policyCache{}
	server := time.Unix(1760000000, 0)
	expires := server.Add(60 * time.Second)
	policy := snapshot{
		Schema: 1, Device: "phone", Version: 1, State: "ACTIVE", Server: server, Expires: &expires,
		TTL: 60, Rules: []rule{{Type: "domain", Value: "youtube.com", Match: "domain_and_subdomains"}},
	}
	if err := cache.accept(policy, "phone", time.Second, 2*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, active := cache.active(10 * time.Second); !active {
		t.Fatal("expected an active policy")
	}
	if err := cache.accept(policy, "phone", 30*time.Second, 31*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, active := cache.active(61 * time.Second); active {
		t.Fatal("same-version retry extended deadline")
	}
	ended := snapshot{Schema: 1, Device: "phone", Version: 2, State: "ENDED"}
	if err := cache.accept(ended, "phone", 62*time.Second, 62*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := cache.accept(policy, "phone", 63*time.Second, 63*time.Second); err == nil {
		t.Fatal("accepted an older version after cancellation")
	}
	if err := cache.accept(ended, "another-phone", 64*time.Second, 64*time.Second); err == nil {
		t.Fatal("accepted another device's policy")
	}
}

func TestDNSBlocksExactAndSubdomainsAndForwardsOtherQueries(t *testing.T) {
	cache := &policyCache{
		policy:   snapshot{State: "ACTIVE", Rules: []rule{{Type: "domain", Value: "youtube.com"}}},
		deadline: time.Second,
	}
	for _, name := range []string{"YouTube.com.", "m.youtube.com."} {
		for _, record := range []uint16{dns.TypeA, dns.TypeAAAA} {
			query := new(dns.Msg).SetQuestion(name, record)
			if got := dnsReply(query, nil, cache, 0).Rcode; got != dns.RcodeNameError {
				t.Fatalf("%s type %d: got rcode %d", name, record, got)
			}
		}
	}
	for _, name := range []string{"notyoutube.com.", "youtube.com.example."} {
		if blocked(name, cache.policy.Rules) {
			t.Fatalf("non-matching domain blocked: %s", name)
		}
	}
	expired := new(dns.Msg).SetQuestion("youtube.com.", dns.TypeA)
	if got := dnsReply(expired, nil, cache, 2*time.Second).Rcode; got != dns.RcodeServerFailure {
		t.Fatalf("expired policy should try upstream, got rcode %d", got)
	}
	query := new(dns.Msg).SetQuestion(probeName, dns.TypeTXT)
	if answer := dnsReply(query, nil, nil, 0); len(answer.Answer) != 1 {
		t.Fatal("local health probe did not return a TXT answer")
	}
}

func TestTransportOrigin(t *testing.T) {
	for _, origin := range []string{"https://focus.example", "http://127.0.0.1:8000", "http://[::1]:8000"} {
		if _, err := connect(origin); err != nil {
			t.Fatalf("valid origin %s: %v", origin, err)
		}
	}
	for _, origin := range []string{"http://example.com", "https://user:secret@example.com", "https://example.com/api"} {
		if _, err := connect(origin); err == nil {
			t.Fatalf("accepted unsafe origin %s", origin)
		}
	}
}
