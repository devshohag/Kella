using System.Net.Mail;
using System.Text;
using Kella.Core.Domain;
using Kella.Infrastructure.Alerting;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Kella.Infrastructure.Reports;

public sealed class ReportSummaryWorker(IServiceScopeFactory scopes, SmtpNotification smtp,
    Microsoft.Extensions.Configuration.IConfiguration config,
    ILogger<ReportSummaryWorker> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        while (await timer.WaitForNextTickAsync(ct))
        {
            try { await ProcessOnceAsync(DateTimeOffset.UtcNow, ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            { log.LogWarning("Report summary sweep failed ({ExceptionType}).", ex.GetType().Name); }
        }
    }

    public async Task ProcessOnceAsync(DateTimeOffset now, CancellationToken ct)
    {
        if (!smtp.Configured) return;
        using var discovery = scopes.CreateScope();
        var organizations = await discovery.ServiceProvider.GetRequiredService<KellaDbContext>().Organizations
            .AsNoTracking().Where(o => o.DisabledAt == null).ToListAsync(ct);
        foreach (var organization in organizations)
        {
            var schedule = SummarySchedule.Read(organization);
            // Lite (L8): the weekly "attacks stopped" report is on by default
            // for owners/admins unless the organization configured its own schedule.
            var liteDefault = string.Equals(config["Kella:Edition"], "Lite", StringComparison.OrdinalIgnoreCase) &&
                              schedule.Recipients.Length == 0;
            if (liteDefault) schedule = schedule with { Weekly = true };
            if ((!schedule.Weekly && !schedule.Daily) || (schedule.Recipients.Length == 0 && !liteDefault)) continue;
            var timeZoneId = NotificationPolicy.Read(organization.Settings).TimeZone;
            if (!TimeZoneInfo.TryFindSystemTimeZoneById(timeZoneId, out var zone)) continue;
            using var scope = scopes.CreateScope();
            scope.ServiceProvider.GetRequiredService<OrgContext>().Set(organization.Id);
            var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var reports = scope.ServiceProvider.GetRequiredService<OperationalReports>();
            var recipients = await db.Users.AsNoTracking().Where(u =>
                (liteDefault ? u.Role == UserRole.Owner || u.Role == UserRole.Admin : schedule.Recipients.Contains(u.Id)) &&
                u.WorkspaceAccessId == null && u.TenantAccessId == null).ToListAsync(ct);
            foreach (var period in schedule.Due(now, zone))
            {
                var known = await db.ReportSummaryDeliveries.AsNoTracking().Where(d => d.PeriodKey == period.Key)
                    .Select(d => d.RecipientId).ToListAsync(ct);
                var targets = recipients.Where(u => !known.Contains(u.Id)).ToArray();
                if (targets.Length == 0) continue;
                var report = await reports.BuildAsync(new(organization.Id, null, null),
                    new(period.From, period.To, "organization", null), ct);
                if (report is null) continue;
                var body = Format(report, schedule.IncludeAi);
                foreach (var target in targets)
                    db.ReportSummaryDeliveries.Add(new ReportSummaryDelivery
                    {
                        OrganizationId = organization.Id, RecipientId = target.Id, RecipientEmail = target.Email,
                        PeriodKey = period.Key,
                        Subject = period.Key.StartsWith("weekly:", StringComparison.Ordinal)
                            ? $"Kella weekly report: attacks stopped {period.Key[7..]}"
                            : $"Kella operational summary {period.Key}",
                        Body = body, NextAttemptAt = now,
                    });
                try { await db.SaveChangesAsync(ct); }
                catch (DbUpdateException ex) when (ex.InnerException is Npgsql.PostgresException { SqlState: "23505" }) { }
                db.ChangeTracker.Clear();
            }

            var stale = now.AddMinutes(-3);
            var next = await db.ReportSummaryDeliveries.Where(d =>
                (d.Status == "pending" && d.NextAttemptAt <= now) || (d.Status == "sending" && d.UpdatedAt <= stale))
                .OrderBy(d => d.NextAttemptAt).ThenBy(d => d.Id).Take(30).ToListAsync(ct);
            foreach (var delivery in next)
            {
                if (delivery.Status == "sending") delivery.Status = "uncertain";
                else if (!recipients.Any(u => u.Id == delivery.RecipientId && u.Email == delivery.RecipientEmail) ||
                    (delivery.PeriodKey.StartsWith("daily:", StringComparison.Ordinal) ? !schedule.Daily : !schedule.Weekly))
                    delivery.Status = "skipped";
                else
                {
                    delivery.Status = "sending";
                    delivery.UpdatedAt = DateTimeOffset.UtcNow;
                    delivery.Attempts++;
                    // Commit the claim before SMTP, and never retry an ambiguous acceptance.
                    if (!await SaveAsync(db, delivery, ct)) continue;
                    try
                    {
                        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        deadline.CancelAfter(TimeSpan.FromSeconds(20));
                        await smtp.SendMailAsync(delivery.RecipientEmail, delivery.Subject, delivery.Body, deadline.Token);
                        delivery.Status = "sent";
                    }
                    catch (SmtpException ex) when (delivery.Attempts < 4 && (int)ex.StatusCode is >= 400 and < 500)
                    { delivery.Status = "pending"; }
                    catch (Exception ex) when (!ct.IsCancellationRequested &&
                        ex is SmtpException or InvalidOperationException or FormatException or OperationCanceledException)
                    { delivery.Status = ex is OperationCanceledException or SmtpException { StatusCode: SmtpStatusCode.GeneralFailure }
                        ? "uncertain" : "failed"; }
                }
                delivery.NextAttemptAt = delivery.Status == "pending" ? now.AddMinutes(1 << delivery.Attempts) : null;
                delivery.UpdatedAt = DateTimeOffset.UtcNow;
                await SaveAsync(db, delivery, ct);
            }
        }
    }

    private static async Task<bool> SaveAsync(KellaDbContext db, ReportSummaryDelivery delivery, CancellationToken ct)
    {
        try { await db.SaveChangesAsync(ct); return true; }
        catch (DbUpdateConcurrencyException) { db.Entry(delivery).State = EntityState.Detached; return false; }
    }

    private static string Format(OperationalReport report, bool includeAi)
    {
        var text = new StringBuilder();
        text.AppendLine($"UTC period {report.Range.From:u} to {report.Range.To:u}");
        text.AppendLine($"Incidents {report.Incidents.Count} · findings {report.Findings.Count} · actions {report.Actions.Count} · health observations {report.Health.Count}");
        var stopped = report.Actions.Count(a => a.Outcome == "Succeeded" &&
            a.Kind is "block_ip" or "hold_sender");
        text.AppendLine($"Attacks stopped this period: {stopped}");
        foreach (var row in report.Incidents.Take(20))
            text.AppendLine($"INC-{row.Number} {row.Severity} {row.Status} {row.Type}");
        if (report.Truncated) text.AppendLine("Result limit reached. Run a shorter report in the dashboard.");
        if (includeAi && report.AiAnalyses.Count > 0)
        {
            text.AppendLine();
            text.AppendLine("AI-generated explanations");
            foreach (var row in report.AiAnalyses.Take(3))
                if (row.Explanation.TryGetProperty("whatHappened", out var summary))
                    text.AppendLine($"{row.IncidentId:D} {summary.GetString()}");
        }
        return text.ToString();
    }
}
