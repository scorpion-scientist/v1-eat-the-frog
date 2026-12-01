# Device verification and recovery

The Android and Windows code is intended for sideload and administrator testing. Validate the runtime behavior on hardware before relying on it, and review Android distribution and permission declarations before store submission.

## Hardware pass

| Area | Verify |
| --- | --- |
| Policy delivery | Pair an Android phone and Windows PC. Start a session with both selected. Check that each changes from pending to applied, partial or failed based on its actual enforcer state. An unpaired guest on the same network should resolve all requested sites normally. |
| Android apps | Open a blocked package before starting and again during a session. Check the focus overlay, Home action, permission revocation, and behavior after expiry. |
| Android network | On Wi-Fi and cellular, try fresh allowed and blocked A/AAAA lookups over the OS resolver, and try changing network mid-session. The split-route VPN handles IPv4 UDP client DNS and can retry a truncated upstream reply over TCP. A client that needs TCP to the virtual DNS endpoint can fail with a large response. Direct IPv6 traffic stays outside the split DNS route. |
| Android conditions | Try system Private DNS, a browser with Secure DNS, a pre-existing VPN and an unvalidated captive portal. Confirm the app guard works independently and DNS health shows failure when the probe detects an unsupported path. Browser-specific resolver bypass may be invisible to the OS probe. |
| Windows network | Start on English Windows 11 with one connected physical Ethernet or Wi-Fi adapter. Test IPv4 and IPv6 DNS, UDP and TCP, A and AAAA, recovery of both DHCP and static DNS, and reachability from a separate LAN device. Both proxy addresses are loopback-only. |
| Windows recovery | Kill the agent process from an elevated shell while active. Confirm service recovery or watchdog restoration. Stop the agent and watchdog separately, and repeat with sleep, reboot and a Wi-Fi change. If the watchdog also fails, use the manual procedure below. |
| Offline expiry | Disconnect both devices with an applied policy and wait through local expiry. Reconnect and confirm fresh health. During a separate run, end the session while a device is offline and verify cancellation reconciles when that device reconnects. |
| Cached sessions | Compare a fresh DNS lookup with an existing browser connection to the same website. Test private DNS, browser Secure DNS and existing streams separately. |

## Windows DNS recovery

1. Run `Stop-Service FocusAgent` in elevated PowerShell. If the watchdog is running, it can restore DNS after the agent's lease expires.
2. To restore immediately, run `& "$env:ProgramData\EatTheFrog\focus-agent.exe" restore`. Keep `dns-journal.json` when there is a restore error.
3. Inspect the journal under `%ProgramData%\EatTheFrog` and confirm the adapter identity before changing DNS manually. Open the adapter's IPv4 and IPv6 properties and use the original automatic or static settings listed in the journal. Flush stale cache entries with `Clear-DnsClientCache`.
4. Revoke the Windows enrollment from the phone if retiring the installation. Use a new pairing code for reinstall.

The agent checks for one physical adapter and verifies the system resolver path. Windows DNS source detection relies on English `netsh` output. Multiple active adapters, split DNS and DNS configurations the inspector cannot classify are treated as unsupported. Recovery only restores settings that still belong to the agent's journal. Router settings and other devices are outside both agents' enforcement paths.
