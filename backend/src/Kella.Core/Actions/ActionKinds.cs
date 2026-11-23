namespace Kella.Core.Actions;

/// <summary>Agent command kinds (SPEC §8.5). Keep in sync with agent/internal/actuators.</summary>
public static class ActionKinds
{
    public const string BlockIp = "block_ip";
    public const string UnblockIp = "unblock_ip";
    public const string HoldSender = "hold_sender";
    public const string ReleaseFilterMessage = "release_filter_message";
    public const string UpdateFilterPolicy = "update_filter_policy";
    public const string ReleaseSender = "release_sender";
    public const string ResetMailboxPassword = "reset_mailbox_password";
    public const string DeleteHeldMessages = "delete_held_messages";
    public const string CapSiteCpu = "cap_site_cpu";
    public const string RestoreSiteCpu = "restore_site_cpu";
    public const string QuarantineSiteFile = "quarantine_site_file";
    public const string RestoreSiteFile = "restore_site_file";
    public const string RestrictVoiceTrunk = "restrict_voice_trunk";
    public const string RestoreVoiceTrunk = "restore_voice_trunk";
    public const string EnableSiteWaf = "enable_site_waf";
    public const string DisableSiteWaf = "disable_site_waf";
    public const string RunCheck = "run_check";
    public const string PauseContainer = "pause_container";
    public const string ResumeContainer = "resume_container";
    public const string PauseRollout = "pause_rollout";
    public const string ResumeRollout = "resume_rollout";

    public static bool IsInfrastructure(string kind) => kind is PauseContainer or ResumeContainer or PauseRollout or ResumeRollout;

    public static readonly IReadOnlySet<string> All = new HashSet<string>
    {
        BlockIp, UnblockIp, HoldSender, ReleaseSender, ReleaseFilterMessage, UpdateFilterPolicy, ResetMailboxPassword, DeleteHeldMessages, CapSiteCpu, RestoreSiteCpu,
        QuarantineSiteFile, RestoreSiteFile, RestrictVoiceTrunk, RestoreVoiceTrunk, RunCheck,
        PauseContainer, ResumeContainer, PauseRollout, ResumeRollout,
    };
}
