// Package model holds the wire types shared with the cloud (SPEC §7). Field names are an API contract.
package model

import "time"

type Event struct {
	ID       string            `json:"id"`
	Ts       time.Time         `json:"ts"`
	Module   string            `json:"module"`
	Type     string            `json:"type"`
	Severity string            `json:"severity"`
	SourceIP string            `json:"sourceIp,omitempty"`
	Attrs    map[string]string `json:"attrs,omitempty"`
}

type EventBatch struct {
	AgentVersion  string    `json:"agentVersion"`
	ServerID      string    `json:"serverId"`
	SentAt        time.Time `json:"sentAt"`
	Events        []Event   `json:"events"`
	SchemaVersion int       `json:"schemaVersion,omitempty"`
	Platform      string    `json:"platform,omitempty"`
}

type EnrollRequest struct {
	EnrollmentKey string `json:"enrollmentKey"`
	Hostname      string `json:"hostname"`
	OS            string `json:"os"`
	CPUCount      int    `json:"cpuCount"`
	RAMMb         int    `json:"ramMb"`
	PublicIP      string `json:"publicIp,omitempty"`
	AgentVersion  string `json:"agentVersion"`
}

type EnrollResponse struct {
	ServerID         string `json:"serverId"`
	AgentToken       string `json:"agentToken"`
	CommandPublicKey string `json:"commandPublicKey"`
}

type Facts struct {
	Detected     []string          `json:"detected"`
	Guards       []string          `json:"guards"`
	Capabilities map[string]string `json:"capabilities,omitempty"`
}

type Command struct {
	Version   int               `json:"version"`
	ServerID  string            `json:"serverId"`
	ActionID  string            `json:"actionId"`
	ID        string            `json:"id"`
	Kind      string            `json:"kind"`
	Params    map[string]string `json:"params"`
	ExpiresAt time.Time         `json:"expiresAt"`
	Signature string            `json:"signature"`
}

type CommandAck struct {
	Ok     bool   `json:"ok"`
	Output string `json:"output,omitempty"`
}

// Event type names (SPEC §7). Never rename.
const (
	TypeHeartbeat           = "server.heartbeat"
	TypeFileChanged         = "server.file_changed"
	TypeServiceDown         = "server.service_down"
	TypeServiceUp           = "server.service_up"
	TypePackageUpdates      = "server.package_updates"
	TypeSoftwareSnapshot    = "server.software_snapshot"
	TypeServiceFailed       = "server.service_failed"
	TypeServiceRecovered    = "server.service_recovered"
	TypeServicesSnapshot    = "server.services_snapshot"
	TypeContainersSnapshot  = "server.containers_snapshot"
	TypeContainerDown       = "container.down"
	TypeContainerUp         = "container.up"
	TypeWindowsRdpFailed    = "server.windows_rdp_failed"
	TypeWindowsRdpSucceeded = "server.windows_rdp_succeeded"
	TypeWindowsActivity     = "server.windows_activity"
	TypeWindowsMalware      = "server.windows_malware"
	TypeSSHAuthFailed       = "server.ssh_auth_failed"
	TypeSSHAuthSuccess      = "server.ssh_auth_succeeded"
	TypeMailAuthFailed      = "mail.auth_failed"
	TypeMailAuthSuccess     = "mail.auth_succeeded"
	TypeMailMessageQueue    = "mail.message_queued"
	TypeMailQueueSize       = "mail.queue_size"
)
