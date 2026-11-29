// SPDX-License-Identifier: AGPL-3.0-only
// Package protocol contains wire-contract constants shared by the agent's
// HTTP client and command verifier.
package protocol

import "runtime"

const (
	CommandEnvelopeV1 = "command-v1"
	CommandEnvelopeV2 = "command-v2"
	CommandEnvelopeV3 = "command-v3"
	CommandSchemaV1   = 1

	// V1 advertised lifecycle-only support and must not unlock a terminal.
	// V2 means the agent implements the bounded framed transport.
	ShellSessionCapabilityV1       = "shell-session-v1"
	ShellSessionCapabilityV2       = "shell-session-v2"
	FileTransferCapabilityV1       = "file-transfer-v1"
	RegistryOperationsCapabilityV1 = "registry-operations-v1"
	PowerOperationsCapabilityV1    = "power-operations-v1"
	EventLogQueryCapabilityV1      = "event-log-query-v1"
	PatchRebootCapabilityV1        = "patch-reboot-v1"
	// PackageManagementCapabilityV1 names Winget-based package discovery/install/
	// upgrade support (issue #55). Always advertised on Windows builds; the server
	// fails closed and never dispatches scan_packages/install_packages to an agent
	// that has not advertised it.
	PackageManagementCapabilityV1 = "package-management-v1"
	// ChocolateyProviderCapabilityV1 names the optional Chocolatey provider. It is
	// advertised only when the operator explicitly enables Chocolatey in the agent
	// config, so a Chocolatey install can never be dispatched to an endpoint that
	// has not opted in.
	ChocolateyProviderCapabilityV1 = "chocolatey-provider-v1"
	// SoftwareDeploymentCapabilityV1 names MSI/EXE software deployment support
	// (issue #56): authenticated HTTPS download, digest/signature verification,
	// bounded install, and reboot policy. The server fails closed and never
	// dispatches deploy_software to an agent that has not advertised it.
	SoftwareDeploymentCapabilityV1 = "software-deployment-v1"
	// ServiceProcessCapabilityV1 names Windows service/process management (issue
	// #57): list services/processes and validated, protected-target-guarded
	// service control and process termination. The server fails closed and never
	// dispatches those kinds to an agent that has not advertised it.
	ServiceProcessCapabilityV1 = "service-process-v1"
	// AgentSelfUpdateCapabilityV1 names signed, staged agent self-update with
	// automatic rollback (issue #63). It is advertised only by Windows builds,
	// because committing an update needs the managed service restart the SCM
	// provides; the server fails closed and never dispatches agent_self_update
	// or agent_update_rollback to an agent that has not advertised it.
	AgentSelfUpdateCapabilityV1 = "agent-self-update-v1"
	SupportChatCapabilityV1     = "support-chat-v1"
	// SupportChatLaunchCapabilityV1 names technician-initiated support chat: the
	// agent opens a browser in the interactive session when a heartbeat ack
	// carries chat_launch_requested (issue #236). It is distinct from
	// SupportChatCapabilityV1, which only covers the end-user-initiated pipe
	// launch (#234); an agent that advertises support-chat-v1 but predates this
	// handler would show an enabled dashboard button that silently does nothing,
	// so the server and dashboard gate the technician launch on THIS capability.
	SupportChatLaunchCapabilityV1 = "support-chat-launch-v1"
	// RelayRoutingCapability (issue #87) means the agent verifies server-signed
	// routing manifests, fails over across regional relays, and refuses
	// unsigned key bundles that arrive through a relay. The server offers a
	// manifest, and enforces strict residency, only for agents advertising it.
	RelayRoutingCapability = "relay-routing"
	// WakeOnLANCapabilityV1 names the wake-proxy role (issue #369): the agent
	// broadcasts Wake-on-LAN magic packets for the MACs in a signed wake_on_lan
	// command. The server never picks an agent without it as a wake proxy.
	WakeOnLANCapabilityV1 = "wake-on-lan-v1"
)

// SupportedCommandEnvelopeVersions returns a fresh slice so callers cannot
// mutate process-global negotiation state.
func SupportedCommandEnvelopeVersions() []string {
	return []string{CommandEnvelopeV3, CommandEnvelopeV2}
}

// SupportedCapabilities returns the optional feature capabilities this agent
// advertises with Chocolatey disabled. A fresh slice is returned so callers
// cannot mutate process-global negotiation state.
func SupportedCapabilities() []string {
	return SupportedCapabilitiesWith(false)
}

// SupportedCapabilitiesWith returns the advertised capabilities, including the
// opt-in Chocolatey provider only when chocolateyEnabled is true. A fresh slice
// is returned so callers cannot mutate process-global negotiation state.
func SupportedCapabilitiesWith(chocolateyEnabled bool) []string {
	caps := []string{
		ShellSessionCapabilityV2,
		FileTransferCapabilityV1,
		RegistryOperationsCapabilityV1,
		PowerOperationsCapabilityV1,
		EventLogQueryCapabilityV1,
		PatchRebootCapabilityV1,
		PackageManagementCapabilityV1,
		SoftwareDeploymentCapabilityV1,
		ServiceProcessCapabilityV1,
		RelayRoutingCapability,
		WakeOnLANCapabilityV1,
	}
	// Self-update commits through a Windows service restart, so only Windows
	// builds advertise it. Elsewhere the server keeps failing closed.
	if runtime.GOOS == "windows" {
		caps = append(caps, AgentSelfUpdateCapabilityV1, SupportChatCapabilityV1, SupportChatLaunchCapabilityV1)
	}
	if chocolateyEnabled {
		caps = append(caps, ChocolateyProviderCapabilityV1)
	}
	return caps
}
