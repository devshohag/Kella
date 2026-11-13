namespace Kella.Api.Endpoints;

public sealed record DashboardScope(Guid? WorkspaceId, Guid? TenantId)
{
    public bool Restricted => WorkspaceId.HasValue || TenantId.HasValue;

    public static DashboardScope From(HttpContext http) => new(
        Guid.TryParse(http.User.FindFirst("workspace_access")?.Value, out var workspace) ? workspace : null,
        Guid.TryParse(http.User.FindFirst("tenant_access")?.Value, out var tenant) ? tenant : null);
}

public sealed class ScopedDashboardRead;
