using Kella.Core.Domain;

namespace Kella.Infrastructure.Pipeline;

public static class RulePolicy
{
    public const string Enforce = "enforce";
    public const string AlertOnly = "alert-only";
    public const string Disabled = "disabled";

    public static string Key(string code, Guid? workspaceId) => $"rules:{workspaceId?.ToString("D") ?? "organization"}:{code}";

    public static string Resolve(IReadOnlyDictionary<string, string> settings, string code, Guid? workspaceId, Guid? tenantId)
    {
        var organization = settings.GetValueOrDefault(Key(code, null));
        if (organization == Disabled) return Disabled;
        var workspace = workspaceId.HasValue ? settings.GetValueOrDefault(Key(code, workspaceId)) : null;
        if (workspace == Disabled) return Disabled;
        if (organization == AlertOnly) return AlertOnly;
        return workspace ?? (workspaceId.HasValue || tenantId.HasValue ? AlertOnly : Enforce);
    }
}
