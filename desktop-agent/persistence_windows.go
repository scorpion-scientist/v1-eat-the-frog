//go:build windows

package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var querySystem = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtQuerySystemInformation")

func bootID() string {
	// SystemBootEnvironmentInformation starts with the boot GUID. If this OS
	// does not provide it, policy remains versioned but cannot resume offline.
	var data [64]byte
	result, _, _ := querySystem.Call(90, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)), 0)
	if result != 0 {
		return ""
	}
	return hex.EncodeToString(data[:16])
}

type savedPolicy struct {
	Boot     string        `json:"boot"`
	Policy   snapshot      `json:"policy"`
	Deadline time.Duration `json:"deadline"`
}

func (c *policyCache) persist() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	data, err := json.Marshal(savedPolicy{Boot: bootID(), Policy: c.policy, Deadline: c.deadline})
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(stateDir(), "policy.json"), data)
}

func (c *policyCache) load(device string) {
	data, err := os.ReadFile(filepath.Join(stateDir(), "policy.json"))
	if err != nil {
		return
	}
	var saved savedPolicy
	if json.Unmarshal(data, &saved) != nil || saved.Policy.Device != device || saved.Policy.Schema != 1 {
		return
	}
	if boot := bootID(); boot != "" && boot == saved.Boot {
		c.policy = saved.Policy
		c.deadline = saved.Deadline
	} else {
		// On a new boot require a fresh, authenticated snapshot. Keep the
		// version floor, but let that snapshot initialize a new deadline.
		c.policy.Version = saved.Policy.Version
	}
}
