//go:build windows

package main

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/miekg/dns"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const agentName = "FocusAgent"
const watchdogName = "FocusWatchdog"

//go:embed windows_dns.ps1
var dnsScript string

var kernel = windows.NewLazySystemDLL("kernel32.dll")
var getTickCount64 = kernel.NewProc("GetTickCount64")

// GetTickCount64 is boot-relative and advances across sleep on supported Windows.
func ticks() time.Duration {
	value, _, _ := getTickCount64.Call()
	return time.Duration(value) * time.Millisecond
}

func stateDir() string { return filepath.Join(os.Getenv("ProgramData"), "EatTheFrog") }

type enrollment struct {
	Base       string `json:"base"`
	Device     string `json:"device_id"`
	Credential string `json:"credential"`
}

type familyDNS struct {
	Family    string   `json:"family"`
	Mode      string   `json:"mode"`
	Addresses []string `json:"addresses"`
}

type adapterDNS struct {
	Index     int         `json:"index"`
	GUID      string      `json:"guid"`
	Signature string      `json:"signature"`
	Families  []familyDNS `json:"families"`
}

type journal struct {
	Baseline  adapterDNS    `json:"baseline"`
	Lease     time.Duration `json:"lease"`
	Restoring string        `json:"restoring,omitempty"`
}

type filter struct {
	proxy     *proxy
	baseline  *adapterDNS
	lastProbe time.Duration
	lastLease time.Duration
	upstreams []string
}

func atomicWrite(path string, data []byte) error {
	f, err := os.CreateTemp(stateDir(), "focus-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, writeErr := f.Write(data)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	from, err := windows.UTF16PtrFromString(f.Name())
	if err != nil {
		return err
	}
	to, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}

func withJournalLock(action func() error) error {
	// Windows mutex ownership belongs to the OS thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	name, _ := windows.UTF16PtrFromString(`Global\EatTheFrogDnsJournal`)
	lock, err := windows.CreateMutex(nil, false, name)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(lock)
	result, err := windows.WaitForSingleObject(lock, 15000)
	if err != nil {
		return err
	}
	if result != windows.WAIT_OBJECT_0 && result != windows.WAIT_ABANDONED {
		return errors.New("DNS journal lock timed out")
	}
	defer windows.ReleaseMutex(lock)
	return action()
}

func saveJournal(base adapterDNS) error {
	data, err := json.Marshal(journal{Baseline: base, Lease: ticks() + 45*time.Second})
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(stateDir(), "dns-journal.json"), data)
}

func powershell(action string, args ...string) ([]byte, error) {
	// Only constants and values parsed from local OS configuration reach this
	// script. Backend policy and enrollment credentials never enter a shell.
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	script := filepath.Join(stateDir(), "windows_dns.ps1")
	binary := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	command := exec.CommandContext(ctx, binary, append([]string{
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-Action", action,
	}, args...)...)
	output, err := command.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("DNS %s failed: %w: %s", action, err, strings.TrimSpace(string(output)))
	}
	return output, nil
}

func inspect(base *adapterDNS) (adapterDNS, error) {
	var args []string
	if base != nil {
		args = []string{"-Index", strconv.Itoa(base.Index), "-Guid", base.GUID}
	}
	output, err := powershell("Inspect", args...)
	if err != nil {
		return adapterDNS{}, err
	}
	var result adapterDNS
	if err := json.Unmarshal(output, &result); err != nil {
		return adapterDNS{}, err
	}
	if len(result.Families) != 2 || result.Index <= 1 {
		return adapterDNS{}, errors.New("incomplete DNS configuration")
	}
	return result, nil
}

func loopback(family string) string {
	if family == "ipv6" {
		return "::1"
	}
	return "127.0.0.1"
}

func setFamily(base adapterDNS, family familyDNS) error {
	args := []string{"-Index", strconv.Itoa(base.Index), "-Guid", base.GUID,
		"-Family", family.Family, "-Mode", family.Mode}
	if len(family.Addresses) != 0 {
		args = append(args, "-Addresses", strings.Join(family.Addresses, ","))
	}
	_, err := powershell("Set", args...)
	return err
}

func owned(family familyDNS) bool {
	return family.Mode == "static" && len(family.Addresses) == 1 && family.Addresses[0] == loopback(family.Family)
}

// Restore only families whose current settings still match what this agent installed.
func restore(force bool) error {
	path := filepath.Join(stateDir(), "dns-journal.json")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var record journal
	if err := json.Unmarshal(data, &record); err != nil {
		return err
	}
	now := ticks()
	if !force && now < record.Lease && record.Lease-now <= 45*time.Second {
		return nil
	}
	current, err := inspect(&record.Baseline)
	if err != nil {
		return err
	}
	for _, original := range record.Baseline.Families {
		for _, family := range current.Families {
			if family.Family != original.Family {
				continue
			}
			// Restoring multiple static servers takes more than one command.
			// An interrupted restore can safely resume from a known prefix.
			prefix := record.Restoring == family.Family &&
				family.Mode == "static" && original.Mode == "static" &&
				len(family.Addresses) > 0 && len(family.Addresses) < len(original.Addresses) &&
				slices.Equal(family.Addresses, original.Addresses[:len(family.Addresses)])
			if !owned(family) && !prefix {
				continue
			}
			record.Restoring = family.Family
			data, err := json.Marshal(record)
			if err != nil {
				return err
			}
			if err := atomicWrite(path, data); err != nil {
				return err
			}
			if err := setFamily(record.Baseline, original); err != nil {
				return err
			}
		}
	}
	_, _ = powershell("Flush")
	return os.Remove(path)
}

func (f *filter) on(cache *policyCache) error {
	return withJournalLock(func() error {
		if f.proxy != nil {
			if ticks()-f.lastProbe < 15*time.Second {
				if ticks()-f.lastLease < 5*time.Second {
					return nil
				}
				if _, err := os.Stat(filepath.Join(stateDir(), "dns-journal.json")); err != nil {
					return err
				}
				f.lastLease = ticks()
				return saveJournal(*f.baseline)
			}
			current, err := inspect(nil)
			if err != nil {
				return err
			}
			if current.GUID != f.baseline.GUID || current.Signature != f.baseline.Signature {
				return errors.New("active network changed")
			}
			for _, family := range current.Families {
				if !owned(family) {
					return errors.New("adapter DNS settings changed")
				}
			}
			if _, err := powershell("Probe"); err != nil {
				return err
			}
			if err := probeUpstream(f.upstreams); err != nil {
				return err
			}
			f.lastProbe = ticks()
			f.lastLease = ticks()
			return saveJournal(*f.baseline)
		}

		if err := restore(true); err != nil {
			return err
		}
		baseline, err := inspect(nil)
		if err != nil {
			return err
		}
		var upstreams []string
		for _, family := range baseline.Families {
			for _, address := range family.Addresses {
				ip := net.ParseIP(strings.Split(address, "%")[0])
				if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
					return errors.New("unsupported upstream DNS configuration")
				}
				if ip.IsLinkLocalUnicast() && ip.To4() == nil && !strings.Contains(address, "%") {
					address += "%" + strconv.Itoa(baseline.Index)
				}
				upstreams = append(upstreams, address)
			}
		}
		if len(upstreams) == 0 || len(upstreams) > 4 {
			return errors.New("unsupported upstream DNS configuration")
		}
		if err := probeUpstream(upstreams); err != nil {
			return err
		}
		f.upstreams = upstreams
		f.proxy, err = startProxy(upstreams, cache, ticks)
		if err != nil {
			return err
		}
		f.baseline = &baseline
		if err := saveJournal(baseline); err != nil {
			return err
		}
		for _, family := range baseline.Families {
			if err := setFamily(baseline, familyDNS{
				Family: family.Family, Mode: "static", Addresses: []string{loopback(family.Family)},
			}); err != nil {
				return err
			}
		}
		_, _ = powershell("Flush")
		if _, err := powershell("Probe"); err != nil {
			return err
		}
		f.lastProbe = ticks()
		f.lastLease = ticks()
		return saveJournal(baseline)
	})
}

func probeUpstream(upstreams []string) error {
	request := new(dns.Msg).SetQuestion("example.com.", dns.TypeA)
	reply, err := forward(request, upstreams)
	if err != nil || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) == 0 {
		return errors.New("upstream DNS probe failed")
	}
	return nil
}

func (f *filter) off() error {
	if f.proxy != nil {
		f.proxy.filtering.Store(false)
	}
	err := withJournalLock(func() error { return restore(true) })
	if err == nil && f.proxy != nil {
		// Keep forwarding DNS if restoration failed. The expired policy itself
		// already fails open, while the watcher keeps trying to repair settings.
		f.proxy.close()
		f.proxy = nil
	}
	return err
}

func protect(data []byte, encrypt bool) ([]byte, error) {
	in := windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
	var out windows.DataBlob
	var err error
	if encrypt {
		err = windows.CryptProtectData(&in, nil, nil, 0, nil,
			windows.CRYPTPROTECT_LOCAL_MACHINE|windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(out.Data))))
	return append([]byte(nil), unsafe.Slice(out.Data, out.Size)...), nil
}

func enroll(ctx context.Context, base, name string) error {
	t, err := connect(base)
	if err != nil {
		return err
	}
	path := filepath.Join(stateDir(), "device.dpapi")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.New("device already enrolled or enrollment file is inaccessible")
	}
	fmt.Print("Pairing code: ")
	line, err := bufio.NewReaderSize(os.Stdin, 128).ReadString('\n')
	if err != nil && line == "" {
		return err
	}
	token := strings.TrimSpace(line)
	if len(token) != 22 {
		return errors.New("expected a 22-character pairing code")
	}
	device := enrollment{Base: base}
	err = t.request(ctx, "POST", "/v1/devices/enroll", "", map[string]string{
		"token": token, "name": name, "platform": "windows",
	}, &device)
	if err != nil {
		return err
	}
	data, err := json.Marshal(device)
	if err != nil {
		return err
	}
	encrypted, err := protect(data, true)
	if err != nil {
		return err
	}
	return atomicWrite(path, encrypted)
}

func serveAgent(ctx context.Context) error {
	data, err := os.ReadFile(filepath.Join(stateDir(), "device.dpapi"))
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return errors.New("empty device credential")
	}
	clear, err := protect(data, false)
	if err != nil {
		return err
	}
	var device enrollment
	if err := json.Unmarshal(clear, &device); err != nil {
		return err
	}
	t, err := connect(device.Base)
	if err != nil {
		return err
	}
	cache := &policyCache{}
	cache.load(device.Device)
	dnsFilter := &filter{}
	var network atomic.Value
	network.Store("inactive")
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		poll(ctx, t, device, cache, &network)
	}()
	defer func() {
		<-pollDone
		if err := dnsFilter.off(); err != nil {
			log.Print(err)
		}
	}()
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	var retryAt time.Duration
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			_, active := cache.active(ticks())
			if !active {
				if err := dnsFilter.off(); err != nil {
					network.Store("degraded")
					log.Print(err)
				} else {
					network.Store("inactive")
				}
			} else if ticks() >= retryAt {
				if err := dnsFilter.on(cache); err != nil {
					log.Print(err)
					network.Store("degraded")
					_ = dnsFilter.off()
					retryAt = ticks() + 10*time.Second
				} else {
					dnsFilter.proxy.filtering.Store(true)
					network.Store("ready")
				}
			}
		}
	}
}

func poll(ctx context.Context, t transport, device enrollment, cache *policyCache, network *atomic.Value) {
	wait := time.Duration(0)
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		sent := ticks()
		var desired snapshot
		err := t.request(ctx, "GET", "/v1/devices/me/policy", device.Credential, nil, &desired)
		if err == httpStatus(401) {
			cache.revoke()
			_ = cache.persist()
			return
		}
		if err != nil {
			wait = min(max(3*time.Second, wait*2), 30*time.Second)
			continue
		}
		wait = 4 * time.Second
		if err := cache.accept(desired, device.Device, sent, ticks()); err != nil {
			log.Print(err)
			continue
		}
		if err := cache.persist(); err != nil {
			log.Print(err)
			cache.revoke()
			continue
		}
		local, active := cache.active(ticks())
		state := network.Load().(string)
		var activeVersion *int64
		status := "failed"
		perEnforcer := map[string]string{}
		if active && state == "ready" {
			activeVersion, status = &local.Version, "applied"
		} else if active && state == "degraded" {
			perEnforcer["network"] = "DNS setup or resolver probe failed"
		} else if !active && state == "inactive" && local.State != "ACTIVE" {
			status = "applied"
		}
		if status == "applied" || len(perEnforcer) > 0 || (!active && state == "degraded") {
			if state == "degraded" {
				perEnforcer["network"] = "DNS setup or recovery needs attention"
			}
			_ = t.request(ctx, "POST", "/v1/devices/me/ack", device.Credential, map[string]any{
				"policy_version": local.Version, "status": status, "errors": perEnforcer,
			}, nil)
		}
		_ = t.request(ctx, "POST", "/v1/devices/me/heartbeat", device.Credential, map[string]any{
			"active_version": activeVersion, "app": "unsupported", "network": state,
			"observed_at": time.Now().Unix(),
		}, nil)
	}
}

func serveWatchdog(ctx context.Context) error {
	timer := time.NewTicker(3 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return withJournalLock(func() error { return restore(true) })
		case <-timer.C:
			if err := withJournalLock(func() error { return restore(false) }); err != nil {
				log.Print(err)
			}
		}
	}
}

type service struct {
	start func() error
	run   func(context.Context) error
}

func (s service) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	statuses <- svc.Status{State: svc.StartPending, WaitHint: 25000}
	if s.start != nil {
		if err := s.start(); err != nil {
			log.Print(err)
			return true, 1
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	statuses <- running
	for {
		select {
		case err := <-done:
			if err != nil {
				log.Print(err)
				return true, 2
			}
			return false, 0
		case req := <-requests:
			switch req.Cmd {
			case svc.Interrogate:
				statuses <- running
			case svc.Stop, svc.Shutdown:
				statuses <- svc.Status{State: svc.StopPending, WaitHint: 25000}
				cancel()
			}
		}
	}
}

func run() error {
	switch {
	case len(os.Args) == 4 && os.Args[1] == "enroll":
		return enroll(context.Background(), os.Args[2], os.Args[3])
	case len(os.Args) == 2 && os.Args[1] == "setup":
		return atomicWrite(filepath.Join(stateDir(), "windows_dns.ps1"), []byte(dnsScript))
	case len(os.Args) == 2 && os.Args[1] == "restore":
		return withJournalLock(func() error { return restore(true) })
	case len(os.Args) == 2 && os.Args[1] == "watchdog":
		return svc.Run(watchdogName, service{
			start: func() error { return withJournalLock(func() error { return restore(true) }) },
			run:   serveWatchdog,
		})
	case len(os.Args) == 2 && os.Args[1] == "service":
		return svc.Run(agentName, service{run: serveAgent})
	}
	return errors.New("usage: focus-agent.exe enroll API_ORIGIN DEVICE_NAME")
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
