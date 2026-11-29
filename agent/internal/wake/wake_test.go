// SPDX-License-Identifier: AGPL-3.0-only
package wake

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"testing"
)

type sent struct {
	addr    string
	port    int
	payload []byte
}

type fakeSender struct {
	sent []sent
	fail map[string]error
}

func (f *fakeSender) Send(addr net.IP, port int, payload []byte) error {
	if err := f.fail[addr.String()]; err != nil {
		return err
	}
	f.sent = append(f.sent, sent{addr.String(), port, append([]byte(nil), payload...)})
	return nil
}

func withFakes(t *testing.T, ifaces []Interface) *fakeSender {
	t.Helper()
	fake := &fakeSender{fail: map[string]error{}}
	originalSender, originalLister := newSender, listInterfaces
	newSender = func() (Sender, func(), error) { return fake, func() {}, nil }
	listInterfaces = func() ([]Interface, error) { return ifaces, nil }
	t.Cleanup(func() { newSender, listInterfaces = originalSender, originalLister })
	return fake
}

func TestMagicPacketIsSixFFsThenSixteenMACs(t *testing.T) {
	mac := []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	packet := MagicPacket(mac)
	if len(packet) != 102 {
		t.Fatalf("len = %d, want 102", len(packet))
	}
	if !bytes.Equal(packet[:6], []byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}) {
		t.Fatalf("header = % x", packet[:6])
	}
	for i := 0; i < 16; i++ {
		if got := packet[6+i*6 : 12+i*6]; !bytes.Equal(got, mac) {
			t.Fatalf("repetition %d = % x", i, got)
		}
	}
}

func TestExecuteSendsToLimitedAndDirectedBroadcastOnPorts9And7(t *testing.T) {
	fake := withFakes(t, []Interface{{Name: "Ethernet", Broadcast: net.IPv4(192, 168, 1, 255)}})
	result := Execute(context.Background(), KindWakeOnLAN, json.RawMessage(`{"mac_addresses":["00:11:22:33:44:55"]}`))
	if result.ExitCode != 0 {
		t.Fatalf("result = %+v", result)
	}
	want := map[string]bool{
		"255.255.255.255:9": true, "255.255.255.255:7": true,
		"192.168.1.255:9": true, "192.168.1.255:7": true,
	}
	if len(fake.sent) != len(want) {
		t.Fatalf("sent %d packets: %+v", len(fake.sent), fake.sent)
	}
	expected := MagicPacket([]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	for _, s := range fake.sent {
		key := s.addr + ":" + itoa(s.port)
		if !want[key] {
			t.Fatalf("unexpected destination %s", key)
		}
		if !bytes.Equal(s.payload, expected) {
			t.Fatalf("payload to %s is not the magic packet", key)
		}
	}
	var report Result
	if err := json.Unmarshal([]byte(result.Stdout), &report); err != nil {
		t.Fatalf("stdout is not a result: %v", err)
	}
	if report.Status != "sent" || report.PacketsSent != 4 || report.MACCount != 1 || len(report.Interfaces) != 2 {
		t.Fatalf("report = %+v", report)
	}
}

func TestExecuteSendsEveryMAC(t *testing.T) {
	fake := withFakes(t, nil)
	result := Execute(context.Background(), KindWakeOnLAN, json.RawMessage(`{"mac_addresses":["00-11-22-33-44-55","aa:bb:cc:dd:ee:ff"]}`))
	if result.ExitCode != 0 || len(fake.sent) != 4 {
		t.Fatalf("result = %+v, sent = %d", result, len(fake.sent))
	}
}

func TestExecuteReportsErrorsPerInterface(t *testing.T) {
	fake := withFakes(t, []Interface{
		{Name: "Ethernet", Broadcast: net.IPv4(10, 0, 0, 255)},
		{Name: "Dock", Broadcast: net.IPv4(10, 1, 0, 255)},
	})
	fake.fail["10.1.0.255"] = errors.New("network unreachable")
	result := Execute(context.Background(), KindWakeOnLAN, json.RawMessage(`{"mac_addresses":["00:11:22:33:44:55"]}`))
	if result.ExitCode != 0 {
		t.Fatalf("a partial send is still a send: %+v", result)
	}
	var report Result
	_ = json.Unmarshal([]byte(result.Stdout), &report)
	var dock *InterfaceResult
	for i := range report.Interfaces {
		if report.Interfaces[i].Name == "Dock" {
			dock = &report.Interfaces[i]
		}
	}
	if dock == nil || dock.PacketsSent != 0 || len(dock.Errors) == 0 || !strings.Contains(dock.Errors[0], "unreachable") {
		t.Fatalf("dock = %+v", dock)
	}
	if report.PacketsSent != 4 {
		t.Fatalf("packets_sent = %d, want 4", report.PacketsSent)
	}
}

func TestExecuteFailsWhenNothingWasSent(t *testing.T) {
	fake := withFakes(t, nil)
	fake.fail["255.255.255.255"] = errors.New("no route")
	result := Execute(context.Background(), KindWakeOnLAN, json.RawMessage(`{"mac_addresses":["00:11:22:33:44:55"]}`))
	if result.ExitCode == 0 || !strings.Contains(result.Stdout, `"status":"failed"`) {
		t.Fatalf("result = %+v", result)
	}
}

func TestExecuteRejectsInvalidPayloads(t *testing.T) {
	many := make([]string, MaxMACAddresses+1)
	for i := range many {
		many[i] = "00:11:22:33:44:55"
	}
	tooMany, _ := json.Marshal(map[string]any{"mac_addresses": many})
	cases := map[string]string{
		"empty list":    `{"mac_addresses":[]}`,
		"missing list":  `{}`,
		"bad mac":       `{"mac_addresses":["00:11:22:33:44"]}`,
		"not hex":       `{"mac_addresses":["zz:11:22:33:44:55"]}`,
		"eui64":         `{"mac_addresses":["00:11:22:33:44:55:66:77"]}`,
		"unknown field": `{"mac_addresses":["00:11:22:33:44:55"],"port":1234}`,
		"too many":      string(tooMany),
		"trailing":      `{"mac_addresses":["00:11:22:33:44:55"]}{}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			fake := withFakes(t, nil)
			result := Execute(context.Background(), KindWakeOnLAN, json.RawMessage(raw))
			if result.ExitCode == 0 || len(fake.sent) != 0 || !strings.Contains(result.Stdout, `"status":"invalid"`) {
				t.Fatalf("result = %+v sent = %d", result, len(fake.sent))
			}
		})
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
