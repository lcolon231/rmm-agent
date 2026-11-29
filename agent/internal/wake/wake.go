// SPDX-License-Identifier: AGPL-3.0-only
// Package wake executes the signed wake_on_lan command (issue #369): this
// endpoint acts as a wake proxy and broadcasts Wake-on-LAN magic packets for
// another endpoint on its local network.
//
// The command can only ever send magic packets for the MACs in the signed
// payload, to fixed broadcast destinations and ports. It is not a general
// packet sender. A result means "sent", never "woke": the target's own
// heartbeat is the only evidence that it came up.
package wake

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/lcolon231/rmm/agent/internal/executor"
)

const (
	KindWakeOnLAN = "wake_on_lan"
	// MaxMACAddresses bounds one wake; the server sends one entry per physical
	// adapter, so this is far above any real endpoint.
	MaxMACAddresses = 16
	// maxInterfaces bounds the directed broadcasts per MAC.
	maxInterfaces = 32
)

// Ports 9 (discard) and 7 (echo) are the conventional Wake-on-LAN ports; NICs
// match the payload, not the port, but some switches only forward one.
var ports = []int{9, 7}

var limitedBroadcast = net.IPv4(255, 255, 255, 255)

// Sender sends one UDP datagram to a broadcast address. The real one uses the
// OS network stack; tests use a fake so no packet ever leaves the machine.
type Sender interface {
	Send(addr net.IP, port int, payload []byte) error
}

// Interface is one up, non-loopback IPv4 interface and its directed broadcast.
type Interface struct {
	Name      string
	Broadcast net.IP
}

// Seams for tests; see udpSender and platformInterfaces for the real ones.
var newSender = openUDPSender
var listInterfaces = platformInterfaces

type payload struct {
	MACAddresses []string `json:"mac_addresses"`
}

// InterfaceResult is what was sent to one destination.
type InterfaceResult struct {
	Name        string   `json:"name"`
	Broadcast   string   `json:"broadcast"`
	PacketsSent int      `json:"packets_sent"`
	Errors      []string `json:"errors,omitempty"`
}

// Result is the command's structured stdout.
type Result struct {
	Status      string            `json:"status"`
	MACCount    int               `json:"mac_count"`
	PacketsSent int               `json:"packets_sent"`
	Interfaces  []InterfaceResult `json:"interfaces"`
	Message     string            `json:"message,omitempty"`
}

// MagicPacket is 6 bytes of 0xFF followed by the MAC repeated 16 times.
func MagicPacket(mac []byte) []byte {
	packet := make([]byte, 0, 6+16*len(mac))
	for i := 0; i < 6; i++ {
		packet = append(packet, 0xFF)
	}
	for i := 0; i < 16; i++ {
		packet = append(packet, mac...)
	}
	return packet
}

// parseMAC accepts exactly six octets separated by ':' or '-'.
func parseMAC(text string) ([]byte, error) {
	normalized := strings.ReplaceAll(text, "-", ":")
	parts := strings.Split(normalized, ":")
	if len(parts) != 6 {
		return nil, fmt.Errorf("MAC address must have six octets")
	}
	mac := make([]byte, 6)
	for i, part := range parts {
		if len(part) != 2 {
			return nil, fmt.Errorf("MAC address octet must be two hex digits")
		}
		value, err := hex.DecodeString(part)
		if err != nil {
			return nil, fmt.Errorf("MAC address octet is not hex")
		}
		mac[i] = value[0]
	}
	return mac, nil
}

func decodeStrict(raw json.RawMessage, target any) error {
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	return nil
}

func parsePayload(raw json.RawMessage) ([][]byte, error) {
	var body payload
	if err := decodeStrict(raw, &body); err != nil {
		return nil, err
	}
	if len(body.MACAddresses) == 0 || len(body.MACAddresses) > MaxMACAddresses {
		return nil, fmt.Errorf("mac_addresses must list 1-%d addresses", MaxMACAddresses)
	}
	macs := make([][]byte, 0, len(body.MACAddresses))
	for _, text := range body.MACAddresses {
		mac, err := parseMAC(text)
		if err != nil {
			return nil, err
		}
		macs = append(macs, mac)
	}
	return macs, nil
}

func report(result Result, exitCode int, stderr string) executor.Result {
	out, _ := json.Marshal(result)
	return executor.Result{ExitCode: exitCode, Stdout: string(out), Stderr: stderr}
}

// Execute validates the signed payload and broadcasts one magic packet per
// MAC to the limited broadcast and every interface's directed broadcast, on
// each Wake-on-LAN port. It succeeds when at least one packet went out.
func Execute(_ context.Context, kind string, raw json.RawMessage) executor.Result {
	if kind != KindWakeOnLAN {
		return report(Result{Status: "unsupported", Interfaces: []InterfaceResult{}}, 1, "unsupported wake operation")
	}
	macs, err := parsePayload(raw)
	if err != nil {
		return report(Result{Status: "invalid", Interfaces: []InterfaceResult{}}, 1, "wake payload is invalid: "+err.Error())
	}

	destinations := []InterfaceResult{{Name: "limited", Broadcast: limitedBroadcast.String()}}
	addresses := []net.IP{limitedBroadcast}
	interfaces, listErr := listInterfaces()
	if len(interfaces) > maxInterfaces {
		interfaces = interfaces[:maxInterfaces]
	}
	for _, iface := range interfaces {
		destinations = append(destinations, InterfaceResult{Name: iface.Name, Broadcast: iface.Broadcast.String()})
		addresses = append(addresses, iface.Broadcast)
	}
	if listErr != nil {
		destinations[0].Errors = append(destinations[0].Errors, "listing interfaces failed: "+listErr.Error())
	}

	sender, closeSender, err := newSender()
	if err != nil {
		return report(Result{Status: "failed", MACCount: len(macs), Interfaces: destinations, Message: "could not open a UDP socket"}, 1, err.Error())
	}
	defer closeSender()

	total := 0
	for _, mac := range macs {
		packet := MagicPacket(mac)
		for i, addr := range addresses {
			for _, port := range ports {
				if err := sender.Send(addr, port, packet); err != nil {
					destinations[i].Errors = append(destinations[i].Errors, fmt.Sprintf("port %d: %v", port, err))
					continue
				}
				destinations[i].PacketsSent++
				total++
			}
		}
	}

	result := Result{Status: "sent", MACCount: len(macs), PacketsSent: total, Interfaces: destinations}
	if total == 0 {
		result.Status = "failed"
		result.Message = "no magic packet could be sent"
		return report(result, 1, result.Message)
	}
	return report(result, 0, "")
}

type udpSender struct{ conn *net.UDPConn }

func (s udpSender) Send(addr net.IP, port int, payload []byte) error {
	_, err := s.conn.WriteToUDP(payload, &net.UDPAddr{IP: addr, Port: port})
	return err
}

// openUDPSender opens one unbound IPv4 UDP socket. Go enables SO_BROADCAST on
// datagram sockets by default, so broadcast destinations need no extra option.
func openUDPSender() (Sender, func(), error) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, func() {}, err
	}
	return udpSender{conn: conn}, func() { _ = conn.Close() }, nil
}

// platformInterfaces lists every up, non-loopback interface's IPv4 directed
// broadcast address, derived from each address and its mask.
func platformInterfaces() ([]Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []Interface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			network, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip := network.IP.To4()
			if ip == nil || len(network.Mask) != net.IPv4len {
				continue
			}
			// /31 and /32 are point-to-point links with no broadcast address.
			if ones, _ := network.Mask.Size(); ones >= 31 {
				continue
			}
			broadcast := make(net.IP, net.IPv4len)
			for i := range ip {
				broadcast[i] = ip[i] | ^network.Mask[i]
			}
			out = append(out, Interface{Name: iface.Name, Broadcast: broadcast})
		}
	}
	return out, nil
}
