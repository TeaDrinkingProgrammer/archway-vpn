# IPsec proposals, PFS and lifetimes

FortiGate profiles accept DH groups 14, 18 (MODP8192), 19, 20 and 21.
The IKE proposal builder explicitly pairs each integrity hash with its PRF
(e.g. `aes128-sha256-prfsha256-modp8192`). This is equivalent to strongSwan's
previous implicit PRF selection. ESP proposals contain no PRF transform.

Phase 2 PFS is optional and disabled by default, preserving existing profiles:

```toml
[ike]
proposals = ["aes128-sha256", "aes256-sha256"]
dh_groups = [18]
lifetime = 86400

[esp]
proposals = ["aes128-sha256", "aes256-sha256"]
pfs = true
dh_groups = [20]
lifetime = 43200
```

When `pfs = true`, at least one Phase 2 group is required. Every ESP proposal
includes the selected groups; no `none` or group-free fallback is added.
When PFS is disabled, stored Phase 2 selections are retained for editing but
not offered. The privileged protocol uses an optional nonempty group list;
an empty enabled list or an unsupported group is rejected.

In IKEv2, the first CHILD_SA created during IKE_AUTH derives its keys from the
IKE exchange. Phase 2's separate DH exchange applies to subsequent
CREATE_CHILD_SA exchanges, including rekeys. This change does not force
childless IKE, which would require separate gateway compatibility testing.

## Lifetime semantics

`lifetime` is an optional **hard lifetime in seconds**, validated from 60 through
2147483647 at both profile and backend deserialization. Omission retains
strongSwan's existing defaults; zero is rejected rather than disabling rekeying.
The maximum avoids signed 32-bit time interval overflow. For an explicit value
L, the margin is floor(L / 10) and the nominal rekey time is L minus the margin.
Randomization subtracts up to one further margin to avoid simultaneous rekeys.

| Setting | IKE example | ESP example |
| --- | ---: | ---: |
| Profile hard lifetime | 86400 | 43200 |
| VICI `rekey_time` | 77760 | 38880 |
| VICI `rand_time` | 8640 | 4320 |
| VICI `over_time` (relative grace period) | 8640 | omitted |
| VICI `life_time` (absolute hard lifetime) | omitted | 43200 |
| VICI `reauth_time` | 0 | not applicable |

IKE expires at `rekey_time + over_time`; CHILD_SA expires at `life_time`.
IKE rekeying refreshes keys without repeating EAP/SAML authentication.
Locally scheduled reauthentication remains disabled (strongSwan's default).
A responder's AUTH_LIFETIME notification can still require reauthentication:
this patch neither overrides that policy nor implements SAML token refresh.
A fresh interactive connection may be necessary if the gateway rejects reuse
of an expired SAML-derived credential. Live behavior needs authorized testing.

DPD remains enabled with `dpd_delay = 30`. Replay protection remains enabled
with strongSwan's default 32-packet replay window; no zero window is configured.
The SAML flow, TLS certificate validation and secret storage are unchanged.
Older profiles load with PFS disabled and engine-default lifetimes. New profiles
using these fields require the updated client: old binaries may ignore unknown
TOML keys and must not be used to consume the new settings.

## Local verification on Arch Linux

The Arch strongSwan 6.2.0-1 package provides `charon-systemd` and all plugins in
Archway's load list. Its `openssl` plugin provides AES-CBC, SHA256 integrity,
PRF-SHA256, PRF/PRF+ KDFs, MODP8192 and ECP384; no custom crypto or additional
plugin is needed for these proposals. `resolve` is needed when VPN DNS is used.

Build the unit-test binary with `cargo test --locked --no-run`, then pass the
absolute path printed for the **binary** test executable to:

```sh
scripts/test-strongswan-isolated.sh /absolute/path/to/target/debug/deps/archway_vpn-HASH
```

This requires bubblewrap and unprivileged user/network namespaces. It starts
namespace-local root with CAP_NET_ADMIN in fresh network, process and mount
namespaces, a read-only host filesystem, and private `/run` and `/tmp`. It loads
the application's actual VICI message against a synthetic `vpn.example.com`
address, lists algorithms and connections, and checks that there are no SAs.
No credentials are loaded, no IKE initiation is requested, and no host routes,
DNS, firewall or services are modified. Namespace teardown removes all state.
The normal suite ignores this test. The separate `scripts/netns-test.sh` runs
the existing kernel tests in throwaway network namespaces.

References:

- [strongSwan SA renewal](https://docs.strongswan.org/docs/latest/config/rekeying.html)
- [strongSwan proposal syntax and PRFs](https://docs.strongswan.org/docs/latest/config/proposals.html)
- [strongSwan connection options](https://docs.strongswan.org/docs/latest/swanctl/swanctlConf.html)
- [Arch package files](https://archlinux.org/packages/extra/x86_64/strongswan/files/)
