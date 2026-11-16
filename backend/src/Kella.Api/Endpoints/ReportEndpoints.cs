using System.Security.Cryptography;
using System.Text.Json;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Alerting;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Reports;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public static class ReportEndpoints
{
    public sealed record ExportInput(ReportRange Range, string Format);
    private sealed record Ticket(Guid Organization, string Actor, Guid? Workspace, Guid? Tenant, ReportRange Range, string Format);

    public static void MapReportEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/reports").RequireAuthorization().AddEndpointFilter<RequireOrgFilter>();
        group.MapGet("", async (DateTimeOffset from, DateTimeOffset to, string? kind, Guid? targetId,
            OrgContext org, HttpContext http, OperationalReports reports, CancellationToken ct) =>
        {
            var range = new ReportRange(from, to, kind ?? "organization", targetId);
            if (!OperationalReports.IsValid(range)) return Results.BadRequest();
            var report = await reports.BuildAsync(Scope(org, http), range, ct);
            return report is null ? Results.NotFound() : Results.Ok(report);
        }).WithMetadata(new ScopedDashboardRead());

        group.MapPost("/export-link", async (ExportInput input, OrgContext org, HttpContext http,
            IDataProtectionProvider crypto, OperationalReports reports, CancellationToken ct) =>
        {
            if (input.Range is null || !OperationalReports.IsValid(input.Range) || !ReportExport.Supports(input.Format))
                return Results.BadRequest();
            var scope = Scope(org, http);
            var report = await reports.BuildAsync(scope, input.Range, ct);
            if (report is null) return Results.NotFound();
            var value = new Ticket(scope.OrganizationId, http.User.FindFirst("sub")!.Value, scope.WorkspaceId,
                scope.TenantId, report.Range, input.Format);
            var ticket = Protector(crypto).Protect(JsonSerializer.Serialize(value), TimeSpan.FromMinutes(5));
            var url = $"/api/reports/download?ticket={Uri.EscapeDataString(ticket)}";
            http.Response.Headers.CacheControl = "no-store";
            return Results.Ok(new { url, expiresInSeconds = 300 });
        }).WithMetadata(new ScopedDashboardRead());

        group.MapGet("/download", async (string ticket, OrgContext org, HttpContext http,
            IDataProtectionProvider crypto, OperationalReports reports, CancellationToken ct) =>
        {
            if (ticket.Length > 3000) return Results.NotFound();
            Ticket? value;
            try { value = JsonSerializer.Deserialize<Ticket>(Protector(crypto).Unprotect(ticket)); }
            catch (Exception ex) when (ex is CryptographicException or JsonException or FormatException)
            { return Results.NotFound(); }
            var scope = Scope(org, http);
            if (value is null || value.Organization != scope.OrganizationId || value.Workspace != scope.WorkspaceId ||
                value.Tenant != scope.TenantId || value.Actor != http.User.FindFirst("sub")?.Value) return Results.NotFound();
            var report = await reports.BuildAsync(scope, value.Range, ct);
            if (report is null) return Results.NotFound();
            var export = ReportExport.Render(report, value.Format);
            http.Response.Headers.CacheControl = "no-store";
            return Results.File(export.Content, export.ContentType, $"kella-report.{value.Format}");
        }).WithMetadata(new ScopedDashboardRead());

        var admin = group.MapGroup("/summary").AddEndpointFilter<AdminFilter>();
        admin.MapGet("", async (OrgContext org, KellaDbContext db, SmtpNotification smtp, CancellationToken ct) =>
        {
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == org.OrganizationId, ct);
            var contacts = await EligibleRecipients(db).OrderBy(u => u.Email).Take(250)
                .Select(u => new { u.Id, u.Name, u.Email }).ToListAsync(ct);
            var deliveries = await db.ReportSummaryDeliveries.AsNoTracking().OrderByDescending(d => d.CreatedAt)
                .Take(100).Select(d => new { d.PeriodKey, d.RecipientEmail, d.Status, d.Attempts, d.UpdatedAt }).ToListAsync(ct);
            return Results.Ok(new { schedule = SummarySchedule.Read(organization), contacts, deliveries,
                timeZone = NotificationPolicy.Read(organization.Settings).TimeZone, smtpConfigured = smtp.Configured });
        });
        admin.MapPut("", async (SummarySchedule schedule, OrgContext org, KellaDbContext db,
            HttpContext http, CancellationToken ct) =>
        {
            if (schedule.Recipients is not { Length: <= 30 } || schedule.Recipients.Distinct().Count() != schedule.Recipients.Length ||
                ((schedule.Daily || schedule.Weekly) && schedule.Recipients.Length == 0)) return Results.BadRequest();
            if (await EligibleRecipients(db).CountAsync(u => schedule.Recipients.Contains(u.Id), ct) != schedule.Recipients.Length)
                return Results.BadRequest();
            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            organization.Settings[SummarySchedule.SettingsKey] = JsonSerializer.Serialize(schedule);
            TenantEndpoints.Audit(db, organization.Id, http, "reports.summary_updated", $"organization:{organization.Id}");
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            return Results.NoContent();
        });
    }

    private static IQueryable<User> EligibleRecipients(KellaDbContext db) =>
        db.Users.Where(u => u.Role != UserRole.Viewer && u.WorkspaceAccessId == null && u.TenantAccessId == null);

    private static ReportScope Scope(OrgContext org, HttpContext http)
    {
        var access = DashboardScope.From(http);
        return new ReportScope(org.OrganizationId!.Value, access.WorkspaceId, access.TenantId);
    }

    private static ITimeLimitedDataProtector Protector(IDataProtectionProvider crypto) =>
        crypto.CreateProtector("Kella.OperationalReports.Download.v1").ToTimeLimitedDataProtector();
}
