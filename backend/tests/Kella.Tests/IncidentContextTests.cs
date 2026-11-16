using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure;
using Kella.Infrastructure.Ai;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;

namespace Kella.Tests;

public sealed class IncidentContextTests
{
    [Fact]
    public async Task Context_authorizes_scope_before_selecting_bounded_and_sanitized_evidence()
    {
        var org = new OrgContext();
        org.Set(Guid.NewGuid());
        var workspace = Guid.NewGuid();
        var customer = Guid.NewGuid();
        var otherCustomer = Guid.NewGuid();
        var options = new DbContextOptionsBuilder<KellaDbContext>()
            .UseInMemoryDatabase(Guid.NewGuid().ToString()).Options;
        await using var db = new KellaDbContext(options, org);
        var organization = org.OrganizationId!.Value;
        var now = DateTimeOffset.UtcNow;
        var server = new Server { Name = "password=actual-server-secret", OrganizationId = organization, CpuCount = 4 };
        var incident = new Incident
        {
            OrganizationId = organization, WorkspaceId = workspace, TenantId = customer, ServerId = server.Id,
            Title = "Call +8801712345678 or mail nonaffected@example.test",
            Summary = "Secret: actual-password. Message body: private-message-contents",
            Type = "mail.outbound_spike", Number = 1, OpenedAt = now,
        };
        db.Servers.Add(server);
        db.Incidents.Add(incident);
        db.Findings.Add(new Finding
        {
            OrganizationId = organization, WorkspaceId = workspace, TenantId = customer, ServerId = server.Id,
            IncidentId = incident.Id, RuleCode = "mail.outbound_spike", Title = "sender nonaffected@example.test",
            Evidence = new()
            {
                ["count"] = "43", ["token"] = "actual-token", ["body"] = "private-message-contents",
                ["sender"] = "nonaffected@example.test", ["phone"] = "+8801712345678",
            },
            LastSeen = now,
        });
        db.Actions.Add(new KellaAction
        {
            OrganizationId = organization, IncidentId = incident.Id, ServerId = server.Id, Kind = "hold_sender",
            Status = ActionStatus.Succeeded, ResultJson = "{\"output\":\"actual-action-secret\"}",
        });
        var allowed = Event(organization, customer);
        var unrelated = Event(organization, otherCustomer);
        var foreign = Event(Guid.NewGuid(), customer);
        db.Events.AddRange(allowed, unrelated, foreign);
        db.Events.AddRange(Enumerable.Range(0, 60).Select(i =>
        {
            var entry = Event(organization, customer);
            entry.Ts = now.AddSeconds(-i - 1);
            return entry;
        }));
        await db.SaveChangesAsync();

        var builder = new IncidentContextBuilder(db, org);
        Assert.Null(await builder.BuildAsync(incident.Id, new(Guid.NewGuid(), workspace, customer), default));
        Assert.Null(await builder.BuildAsync(incident.Id, new(organization, workspace, otherCustomer), default));
        Assert.Null(await builder.BuildAsync(incident.Id, new(organization, Guid.NewGuid(), customer), default));
        var context = Assert.IsType<IncidentContext>(await builder.BuildAsync(incident.Id, new(organization, workspace, customer), default));
        Assert.Equal(50, context.Evidence.Count);
        Assert.Equal(1, context.ContextVersion);
        Assert.Null(context.Server);
        Assert.Equal(ActionStatus.Succeeded, Assert.Single(context.Actions).Outcome);
        Assert.Contains(context.Evidence, e => e.Reference == $"event:{allowed.Id:D}");
        Assert.DoesNotContain(context.Evidence, e => e.Id == unrelated.Id || e.Id == foreign.Id);
        var json = context.ToProviderJson();
        Assert.Contains("\"count\":43", json);
        Assert.DoesNotContain("actual-", json);
        Assert.DoesNotContain("nonaffected", json);
        Assert.DoesNotContain("8801712345678", json);
        Assert.DoesNotContain("private-message-contents", json);
        Assert.Equal(4, (await builder.BuildAsync(incident.Id, new(organization), default))!.Server!.CpuCount);

        KellaEvent Event(Guid eventOrg, Guid tenant) => new()
        {
            OrganizationId = eventOrg, WorkspaceId = workspace, TenantId = tenant, ServerId = server.Id,
            Type = EventTypes.MailMessageQueued, Module = "mail", Ts = now, Attrs = new() { ["body"] = "private-message-contents" },
        };
    }
}
