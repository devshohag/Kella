using System.Net.Http.Json;
using System.Text.Json;
using Kella.Api;
using Kella.Api.Endpoints;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

public class MailFilterReviewTests
{
    [Fact]
    public void Equal_timestamp_revisions_are_unresolved_regardless_of_UUID_order()
    {
        var at = DateTimeOffset.UtcNow;
        var held = new KellaEvent { Module = "mail", Type = EventTypes.MailFilterVerdict, Ts = at, Attrs = MailFilterTests.Verdict() };
        var released = new KellaEvent { Module = "mail", Type = held.Type, Ts = at, Attrs = new(held.Attrs) { ["state"] = "released", ["revision"] = "r2" } };
        Assert.True(MailFilterObservations.Newest([held, released]).Ambiguous);
        Assert.True(MailFilterObservations.Newest([released, held]).Ambiguous);
        released.Ts = at.AddTicks(10);
        var latest = MailFilterObservations.Newest([held, released]);
        Assert.False(latest.Ambiguous);
        Assert.Equal(released.Id, latest.Event.Id);
        Assert.False(MailFilterObservations.Newest([held, held]).Ambiguous);
    }

    [Fact]
    public void Unicode_limits_use_UTF16_and_multi_value_enums_are_rejected()
    {
        foreach (var (value, accepted) in new[] { (string.Concat(Enumerable.Repeat("😀", 100)), true),
            (string.Concat(Enumerable.Repeat("😀", 101)), false), (new string('ক', 200), true) })
        {
            var attrs = MailFilterTests.Verdict();
            attrs["subject"] = value;
            Assert.Equal(accepted, MailFilterEvents.Valid(EventTypes.MailFilterVerdict, attrs));
        }
        foreach (var (key, value) in new[] { ("direction", "incoming outgoing"), ("category", "spam phishing"),
            ("verdict", "spam quarantined"), ("state", "released deleted"), ("score", "0x1p2"), ("schema adapter", "bad key") })
        {
            var attrs = MailFilterTests.Verdict();
            attrs[key] = value;
            Assert.False(MailFilterEvents.Valid(EventTypes.MailFilterVerdict, attrs));
        }
    }

    [Fact]
    public async Task Conflicts_block_controls_and_history_survives_revisions_without_crossing_customer_scope()
    {
        using var factory = MailFilterTests.Factory();
        using var agent = factory.CreateClient();
        var enrollment = await agent.PostAsJsonAsync("/api/agent/enroll", new EnrollRequest(
            DatabaseSeeder.DevEnrollmentKey, "review-fixture", "Ubuntu", 2, 2048, "192.0.2.10", "test"));
        enrollment.EnsureSuccessStatusCode();
        var identity = (await enrollment.Content.ReadFromJsonAsync<EnrollResponse>())!;
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var server = await db.Servers.IgnoreQueryFilters().SingleAsync(s => s.Id == identity.ServerId);
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(server.OrganizationId);
        var alice = new Tenant { OrganizationId = server.OrganizationId, Name = "Alice" };
        var bob = new Tenant { OrganizationId = server.OrganizationId, Name = "Bob" };
        var at = DateTimeOffset.UtcNow.AddSeconds(-30);
        KellaEvent Event(Guid tenant, string id, string state, string revision, DateTimeOffset ts) => new()
        {
            Id = Guid.Parse(id), OrganizationId = server.OrganizationId, ServerId = server.Id, TenantId = tenant,
            Module = "mail", Type = EventTypes.MailFilterVerdict, Ts = ts,
            Attrs = new(MailFilterTests.Verdict()) { ["state"] = state, ["revision"] = revision },
        };
        var held = Event(alice.Id, "ffffffff-ffff-4fff-bfff-fffffffffff1", "held", "r1", at);
        var released = Event(alice.Id, "00000000-0000-4000-8000-000000000002", "released", "r2", at);
        var priorOwner = Event(bob.Id, "00000000-0000-4000-8000-000000000003", "held", "r0", at.AddSeconds(-1));
        var health = new KellaEvent { OrganizationId = server.OrganizationId, ServerId = server.Id, Module = "mail",
            Type = EventTypes.MailFilterHealth, Ts = at, Attrs = MailFilterTests.Health() };
        KellaAction Release(KellaEvent evidence) => new()
        {
            OrganizationId = server.OrganizationId, ServerId = server.Id, Kind = ActionKinds.ReleaseFilterMessage,
            Status = ActionStatus.Succeeded, Mode = ActionMode.Approval,
            Params = new() { ["evidenceId"] = evidence.Id.ToString("D"), ["adapter"] = "fixture", ["messageId"] = "m1",
                ["recipient"] = "alice@example.test", ["revision"] = evidence.Attrs["revision"] },
        };
        var action = Release(held);
        var otherCustomerAction = Release(priorOwner);
        db.AddRange(alice, bob, held, released, priorOwner, health, action, otherCustomerAction);
        await db.SaveChangesAsync();
        using var admin = await MailFilterTests.UserClient(factory, server.OrganizationId, UserRole.Admin);
        using var viewer = await MailFilterTests.UserClient(factory, server.OrganizationId, UserRole.Viewer, alice.Id);
        var list = await viewer.GetFromJsonAsync<JsonElement>("/api/mail-security?held=true");
        Assert.True(Assert.Single(list.GetProperty("messages").EnumerateArray()).GetProperty("ambiguous").GetBoolean());
        Assert.Equal(1, list.GetProperty("totals").GetProperty("unresolved").GetInt32());
        Assert.Equal(action.Id, Assert.Single(list.GetProperty("actions").EnumerateArray()).GetProperty("id").GetGuid());
        var detail = await viewer.GetFromJsonAsync<JsonElement>($"/api/mail-security/messages/{released.Id}");
        Assert.True(detail.GetProperty("message").GetProperty("ambiguous").GetBoolean());
        Assert.Equal(action.Id, Assert.Single(detail.GetProperty("actions").EnumerateArray()).GetProperty("id").GetGuid());
        Assert.Equal(2, (await admin.GetFromJsonAsync<JsonElement>($"/api/mail-security/messages/{released.Id}"))
            .GetProperty("actions").GetArrayLength());
        Assert.False(await MailFilterControl.CanTargetAsync(db, Release(held), default));
        var fresh = Event(alice.Id, "00000000-0000-4000-8000-000000000004", "released", "r3", at.AddSeconds(1));
        db.Add(fresh);
        await db.SaveChangesAsync();
        Assert.Empty((await viewer.GetFromJsonAsync<JsonElement>("/api/mail-security?held=true")).GetProperty("messages").EnumerateArray());
        detail = await viewer.GetFromJsonAsync<JsonElement>($"/api/mail-security/messages/{fresh.Id}");
        Assert.False(detail.GetProperty("message").GetProperty("ambiguous").GetBoolean());
        Assert.Equal(action.Id, Assert.Single(detail.GetProperty("actions").EnumerateArray()).GetProperty("id").GetGuid());
        var conflict = new KellaEvent { OrganizationId = server.OrganizationId, ServerId = server.Id, Module = "mail",
            Type = EventTypes.MailFilterHealth, Ts = at, Attrs = new(health.Attrs) { ["status"] = "unavailable" } };
        db.Add(conflict);
        await db.SaveChangesAsync();
        Assert.Null(await MailFilterControl.LatestHealthAsync(db, server.Id, "fixture", default));
    }
}
