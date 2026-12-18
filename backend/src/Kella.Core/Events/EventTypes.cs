namespace Kella.Core.Events;

/// <summary>Stable event type names. These are an API contract (SPEC §7) — never rename.</summary>
public static class EventTypes
{
    public const string ServerHeartbeat = "server.heartbeat";
    public const string FileChanged = "server.file_changed";
    public const string SshAuthFailed = "server.ssh_auth_failed";
    public const string SshAuthSucceeded = "server.ssh_auth_succeeded";
    public const string ServiceDown = "server.service_down";
    public const string ServiceUp = "server.service_up";
    public const string PackageUpdates = "server.package_updates";
    public const string SoftwareSnapshot = "server.software_snapshot";
    public const string ServiceFailed = "server.service_failed";
    public const string ServiceRecovered = "server.service_recovered";
    public const string ServicesSnapshot = "server.services_snapshot";
    public const string ContainersSnapshot = "server.containers_snapshot";
    public const string ContainerDown = "container.down";
    public const string ContainerUp = "container.up";
    public const string WindowsRdpFailed = "server.windows_rdp_failed";
    public const string WindowsRdpSucceeded = "server.windows_rdp_succeeded";
    public const string WindowsActivity = "server.windows_activity";
    public const string WindowsMalware = "server.windows_malware";

    public const string MailAuthFailed = "mail.auth_failed";
    public const string MailAuthSucceeded = "mail.auth_succeeded";
    public const string MailMessageQueued = "mail.message_queued";
    public const string MailQueueSize = "mail.queue_size";
    public const string MailFilterHealth = "mail.filter_health";
    public const string MailFilterVerdict = "mail.filter_verdict";
    public const string MailCampaignConfirmed = "mail.campaign_confirmed";

    public const string WebRequestSummary = "web.request_summary";
    public const string WebSourceStatus = "web.source_status";
    public const string WebMalwareScan = "web.malware_scan";

    public const string VoiceSipAuthFailed = "voice.sip_auth_failed";
    public const string VoiceSipAuthSucceeded = "voice.sip_auth_succeeded";
    public const string VoiceCallStarted = "voice.call_started";
    public const string VoiceCallEnded = "voice.call_ended";
    public const string DatabaseHealth = "database.health";
    public const string DatabaseAuthFailed = "database.auth_failed";
    public const string DockerSource = "container.source";
    public const string DockerInventory = "container.inventory";
    public const string DockerLifecycle = "container.lifecycle";
    public const string DockerScanner = "container.scanner";
    public const string DockerVulnerability = "container.vulnerability";
    public const string KubernetesSource = "kubernetes.source";
    public const string KubernetesInventory = "kubernetes.inventory";
    public const string KubernetesWarning = "kubernetes.warning";
    public const string DockerRuntime = "container.runtime";
    public const string DockerRuntimeStatus = "container.runtime_status";
    public const string KubernetesRuntime = "kubernetes.runtime";
    public const string KubernetesRuntimeStatus = "kubernetes.runtime_status";
}

public static class Modules
{
    public const string Server = "server";
    public const string Mail = "mail";
    public const string Web = "web";
    public const string Voice = "voice";
}
