using System.Text.Json;
using Kella.Core.Rules;

namespace Kella.Infrastructure.Pipeline;

public static class RulePolicy
{
    public const string Enforce = "enforce";
    public const string AlertOnly = "alert-only";
    public const string ApprovalRequired = "approval-required";
    public const string Disabled = "disabled";
    public const string SshParametersKey = "rules:organization:ssh.bruteforce:parameters";

    public static SshRuleParameters SshParameters(IReadOnlyDictionary<string, string> settings)
    {
        if (!settings.TryGetValue(SshParametersKey, out var raw)) return SshRuleParameters.Default;
        try
        {
            var parameters = JsonSerializer.Deserialize<SshRuleParameters>(raw);
            if (parameters?.IsValid() == true) return parameters;
        }
        catch (JsonException)
        {
            // Existing settings may have been written by an older or external client.
        }
        return SshRuleParameters.Default;
    }

    public static string Key(string code, Guid? workspaceId, Guid? tenantId = null) =>
        tenantId is Guid customer
            ? $"rules:customer:{customer:D}:{code}"
            : $"rules:{workspaceId?.ToString("D") ?? "organization"}:{code}";

    public static string PlaybookKey(string code, Guid? workspaceId, Guid? tenantId = null) =>
        "playbook:" + Key(code, workspaceId, tenantId);

    public static bool AllowsAction(IReadOnlyDictionary<string, string> settings, string code, Guid? workspaceId, Guid? tenantId, string kind)
    {
        bool Allows(Guid? workspace, Guid? customer) =>
            !settings.TryGetValue(PlaybookKey(code, workspace, customer), out var configured) ||
            configured.Split(',').Contains(kind, StringComparer.Ordinal);
        return Allows(null, null) && (!workspaceId.HasValue || Allows(workspaceId, null)) &&
            (!tenantId.HasValue || Allows(null, tenantId));
    }

    public static string Resolve(IReadOnlyDictionary<string, string> settings, string code, Guid? workspaceId, Guid? tenantId)
    {
        var organization = settings.GetValueOrDefault(Key(code, null));
        var workspace = workspaceId.HasValue ? settings.GetValueOrDefault(Key(code, workspaceId)) : null;
        var customer = tenantId.HasValue ? settings.GetValueOrDefault(Key(code, null, tenantId)) : null;
        if (organization == Disabled || workspace == Disabled || customer == Disabled) return Disabled;
        if (organization == AlertOnly || workspace == AlertOnly || customer == AlertOnly) return AlertOnly;
        if ((workspaceId.HasValue && workspace is not (Enforce or ApprovalRequired)) ||
            (tenantId.HasValue && customer is not (Enforce or ApprovalRequired)))
            return AlertOnly;
        if (organization == ApprovalRequired || workspace == ApprovalRequired || customer == ApprovalRequired)
            return ApprovalRequired;
        return Enforce;
    }
}
