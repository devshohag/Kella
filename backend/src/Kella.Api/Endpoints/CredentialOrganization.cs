using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

internal static class CredentialOrganization
{
    public static Task<Guid?> LoginAsync(KellaDbContext db, string email, CancellationToken ct) =>
        db.Database.IsNpgsql()
            ? db.Database.SqlQuery<Guid?>($"""SELECT public.kella_login_org({email}) AS "Value" """).SingleAsync(ct)
            : db.Users.IgnoreQueryFilters().Where(u => u.Email == email).Select(u => (Guid?)u.OrganizationId).FirstOrDefaultAsync(ct);

    public static Task<Guid?> TelegramAsync(KellaDbContext db, string chatId, CancellationToken ct) =>
        db.Database.IsNpgsql()
            ? db.Database.SqlQuery<Guid?>($"""SELECT public.kella_telegram_org({chatId}) AS "Value" """).SingleAsync(ct)
            : UniqueAsync(db.Users.IgnoreQueryFilters().Where(u => u.TelegramChatId == chatId).Select(u => u.OrganizationId), ct);

    public static Task<Guid?> AgentAsync(KellaDbContext db, string hash, CancellationToken ct) =>
        db.Database.IsNpgsql()
            ? db.Database.SqlQuery<Guid?>($"""SELECT public.kella_agent_org({hash}) AS "Value" """).SingleAsync(ct)
            : UniqueAsync(db.Servers.IgnoreQueryFilters().Where(s => s.KeyHash == hash).Select(s => s.OrganizationId), ct);

    public static Task<Guid?> EnrollmentAsync(KellaDbContext db, string hash, CancellationToken ct) =>
        db.Database.IsNpgsql()
            ? db.Database.SqlQuery<Guid?>($"""SELECT public.kella_enrollment_org({hash}) AS "Value" """).SingleAsync(ct)
            : db.EnrollmentKeys.IgnoreQueryFilters().Where(k => k.KeyHash == hash).Select(k => (Guid?)k.OrganizationId).FirstOrDefaultAsync(ct);

    public static Task<Guid?> HeartbeatAsync(KellaDbContext db, string hash, CancellationToken ct) =>
        db.Database.IsNpgsql()
            ? db.Database.SqlQuery<Guid?>($"""SELECT public.kella_heartbeat_org({hash}) AS "Value" """).SingleAsync(ct)
            : UniqueAsync(db.Monitors.IgnoreQueryFilters().Where(m => m.PingTokenHash == hash).Select(m => m.OrganizationId), ct);

    public static Task<Guid?> StatusPageAsync(KellaDbContext db, string slug, CancellationToken ct) =>
        db.Database.IsNpgsql()
            ? db.Database.SqlQuery<Guid?>($"""SELECT public.kella_status_org({slug}) AS "Value" """).SingleAsync(ct)
            : db.StatusPages.IgnoreQueryFilters().Where(p => p.Slug == slug && p.Enabled)
                .Select(p => (Guid?)p.OrganizationId).FirstOrDefaultAsync(ct);

    private static async Task<Guid?> UniqueAsync(IQueryable<Guid> query, CancellationToken ct)
    {
        var matches = await query.Take(2).ToListAsync(ct);
        return matches.Count == 1 ? matches[0] : null;
    }
}
