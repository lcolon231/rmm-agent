# Waking an offline endpoint

Issue #369 adds a **Wake** action for an offline endpoint. A sleeping endpoint
cannot receive a command, so NodeLink asks up to three **wake proxies** in the
same site to broadcast a Wake-on-LAN magic packet for it. A wake proxy is an
online, `active` endpoint whose agent advertises `wake-on-lan-v1`. The wake
succeeds when the target's own heartbeat arrives. If no heartbeat arrives
within 5 minutes, the wake reads **No response**.

## Endpoint prerequisites

Wake-on-LAN depends on the hardware and the network, and NodeLink cannot
change either remotely. Prepare an endpoint before you rely on waking it:

1. **Wake-on-LAN is on in the BIOS/UEFI.** The setting is often called "Wake on
   LAN", "Power on by PCI-E", or "Remote wake up". Some vendors turn it off by
   default, or turn it off after a firmware update.
2. **The network adapter allows wake.** In Device Manager, open the wired
   adapter. On the **Power Management** tab, tick **Allow this device to wake
   the computer** and **Only allow a magic packet to wake the computer**. On the
   **Advanced** tab, set **Wake on Magic Packet** to *Enabled*.
3. **Fast Startup is off.** A Fast Startup shutdown is a hibernation, and many
   adapters ignore wake requests from it. Turn it off in **Control Panel >
   Power Options > Choose what the power buttons do**, or run
   `powercfg /h off` as an administrator.
4. **The endpoint is on wired Ethernet.** NodeLink does not support Wi-Fi
   Wake-on-LAN.
5. **The endpoint has standby power.** It must be plugged in, and a laptop must
   be on AC power. Power strips that switch off overnight cut standby power.
6. **Another endpoint in the same site is online.** It must be on the same
   network segment, and run an agent that supports waking. NodeLink prefers
   wake proxies on the target's subnet.

NodeLink also needs the endpoint's MAC address. It comes from network
inventory, so the endpoint must have reported inventory at least once while it
was online.

## Using Wake

Wake appears on endpoint detail, and in the endpoint drawer of the Endpoints
list, while the endpoint is offline. It is disabled with a reason when:

- no other endpoint in the site is online to send the packet
  (`wake_no_proxy_online`),
- NodeLink has no MAC address for the endpoint (`wake_no_mac_known`), or
- your role is below `operator`, or your client role is below `client_operator`
  (`wake_not_authorized`).

Wake is hidden for online and revoked endpoints. A quarantined endpoint can be
woken, so you can bring it online for an investigation. It still receives no
commands.

After you click Wake, the action shows "Wake sent via *proxy*, waiting for
heartbeat…". Clicking again while a wake is pending does nothing new.
The endpoint shows Online as soon as its heartbeat is accepted.

## API

Operator sessions and API tokens can use both routes:

- `GET /api/v1/endpoints/{endpoint_id}/wake` returns `available`, `reason` (one
  of the codes below, or `null`), and the `latest` wake with its `status`
  (`pending`, `succeeded`, or `no_response`), its proxies, and their command ids.
- `POST /api/v1/endpoints/{endpoint_id}/wake` with body `{}` returns `201` and
  the new wake. It accepts an `Idempotency-Key` header, and
  `approval_request_id` or `emergency_override_id` when an approval policy
  covers `wake_on_lan`.

The POST checks its admission rules in this order:

| Refusal | Status | Code |
| --- | --- | --- |
| Endpoint not visible under the client boundary | 404 | none |
| Client role below `client_operator` | 403 | none |
| Operator role below `operator` | 403 | `wake_not_authorized` |
| Endpoint is revoked | 409 | `wake_target_revoked` |
| Endpoint is online | 409 | `wake_target_online` |
| No physical-adapter MAC in the latest network inventory | 409 | `wake_no_mac_known` |
| No eligible wake proxy in the site | 409 | `wake_no_proxy_online` |
| A wake is already pending; `detail.wake` is the existing wake | 409 | `wake_already_pending` |
| Approval policy not satisfied | 409 | `approval_required` and the other approval-gate codes |

`wake_on_lan` cannot be sent through `POST /agents/{agent_id}/commands`
(`wake_on_lan_requires_wake_request`) or as a scheduled task.

## How it works

- **MACs.** Every adapter in the target's latest network inventory that has a
  valid MAC. NodeLink skips virtual, loopback, VPN, and hypervisor adapters,
  using the adapter name and type.
- **Choosing the wake proxy.** Candidates are agents in the target's site that
  are online, `active`, advertise `wake-on-lan-v1`, and are not the target.
  Because a site belongs to one client, another client's machine never acts on
  this network. Candidates on the same subnet as one of the target's
  last-known addresses rank first. NodeLink works this out from the subnet
  masks in network inventory. Ties go to the most recent heartbeat. The top
  `WAKE_PROXY_COUNT` (default 3) are used.
- **The command.** Each wake proxy gets one ordinary signed `wake_on_lan`
  command, with expiry and nonce: `{"mac_addresses": ["aa:bb:cc:dd:ee:ff", …]}`.
  The agent accepts at most 16 MACs and rejects unknown fields. It sends only
  magic packets (6 × `0xFF`, then the MAC 16 times) to `255.255.255.255` and to
  each up, non-loopback IPv4 interface's directed broadcast, on UDP ports 9 and
  7. The end user sees nothing.
- **The result.** The proxy reports how many packets it sent on each interface,
  and any error per interface. A result means "sent", never "woke".
- **The outcome.** The wake record is set to `succeeded` when a heartbeat from
  the target is accepted after the wake was created. It becomes `no_response`
  once it is still pending after `WAKE_NO_RESPONSE_SECONDS` (default 300). This
  is worked out when the wake is read, so no background job is needed.
- **No maintenance window or consent.** Waking is not a reboot or shutdown. It
  changes nothing on the proxy, and it powers on a machine nobody is using.
- **Audit.** `wake.requested` records the operator, target, wake proxies,
  command ids, and MAC count. `wake.decided` records the outcome. Each proxy
  command also gets the usual `command.dispatched` event.

## Troubleshooting a wake with no response

1. Open the wake proxy's `wake_on_lan` command result. If `packets_sent` is `0`,
   or every interface shows an error, the packet never left. Check that
   endpoint's network.
2. If packets were sent, check that the proxy is on the same subnet as the
   target. Routers do not forward broadcasts. Put an endpoint on the target's
   segment, or wake it from one that is.
3. Work through the [endpoint prerequisites](#endpoint-prerequisites) on the
   target: BIOS setting, adapter power management, Fast Startup, wired
   connection, and standby power.
4. Check the target's network inventory for its MAC address. A replaced network
   card or a dock that the endpoint has not reported yet has a MAC that NodeLink
   does not know.

## Status

- **Implemented now:**
  - waking one offline endpoint from up to three same-site wake proxies,
  - the wake read and request API,
  - the dashboard action on endpoint detail and the Endpoints drawer,
  - approval-policy gating, and
  - audit events.
- **Planned:** bulk wake, and scheduled wake before a maintenance window. Both
  are meant to reuse the wake record and the logic that chooses wake proxies.
- **Not implemented:**
  - waking across subnets or sites (directed broadcast through routers, a
    cloud-side sender, or proxies in other sites),
  - out-of-band management (vPro, iDRAC, iLO),
  - turning on Wake-on-LAN or turning off Fast Startup remotely,
  - Wi-Fi wake, and
  - SecureOn passwords.
