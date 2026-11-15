using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Kella.Api;
using Kella.Api.Auth;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Graph;
using Kella.Core.Rules;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Graph;
using Kella.Infrastructure.Pipeline;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Kella.Tests;

/// <summary>docs/GRAPH-ROADMAP.md Phase G2 (deterministic analysis).</summary>
public class GraphAnalysisTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    internal sealed class Fixture
    {
        public required DbContextOptions<KellaDbContext> Options { get; init; }
        public Guid Org { get; init; }
        public Guid Server1 { get; init; }
        public Guid Server2 { get; init; }
        public Dictionary<string, Guid> Tenants { get; } = [];

        public KellaDbContext Db()
        {
            var org = new OrgContext();
            org.Set(Org);
            return new KellaDbContext(Options, org);
        }
    }

    /// <summary>Customers A, B and C share mail-01 and its sending IP; D is alone on mail-02; a PBX trunk sits on mail-01.</summary>
    internal static async Task<Fixture> SeedAsync(DbContextOptions<KellaDbContext>? options = null, Action<Organization>? configure = null)
    {
        options ??= new DbContextOptionsBuilder<KellaDbContext>().UseInMemoryDatabase(Guid.NewGuid().ToString()).Options;
        var organization = new Organization { Name = "Analysis org" };
        organization.Settings[GraphOptions.EnabledSetting] = "true";
        var server1 = new Server
        {
            OrganizationId = organization.Id, Name = "mail-01", Status = ServerStatus.Online, PublicIp = "203.0.113.10",
            Detected = ["postfix", "dovecot", "asterisk", "unknownd"], Capabilities = new() { ["version.postfix"] = "3.7.11" },
        };
        var server2 = new Server { OrganizationId = organization.Id, Name = "mail-02", Status = ServerStatus.Online, Detected = ["postfix"] };
        organization.Settings[MailSendingAddress.Key(server1.Id)] = "203.0.113.11";
        organization.Settings[MailSendingAddress.Key(server2.Id)] = "203.0.113.21";
        configure?.Invoke(organization);
        var fixture = new Fixture { Options = options, Org = organization.Id, Server1 = server1.Id, Server2 = server2.Id };
        await using var db = new KellaDbContext(options, new OrgContext());
        db.AddRange(organization, server1, server2);
        foreach (var (name, mailbox, server) in new[] { ("A", "alice@a.test", server1), ("B", "bob@b.test", server1),
                     ("C", "carol@c.test", server1), ("D", "dave@d.test", server2) })
        {
            var tenant = new Tenant { OrganizationId = organization.Id, Name = $"Customer {name}" };
            fixture.Tenants[name] = tenant.Id;
            db.AddRange(tenant, new Asset { OrganizationId = organization.Id, TenantId = tenant.Id, ServerId = server.Id, Kind = AssetKind.Mailbox, Identifier = mailbox });
        }
        db.Add(new Asset { OrganizationId = organization.Id, TenantId = fixture.Tenants["A"], ServerId = server1.Id, Kind = AssetKind.SipTrunk, Identifier = "trunk-a" });
        await db.SaveChangesAsync();
        await using var scoped = fixture.Db();
        await new GraphInventory(new GraphOptions()).ReconcileAsync(scoped, fixture.Org, Now, CancellationToken.None);
        await scoped.SaveChangesAsync();
        return fixture;
    }

    internal static async Task AttackAsync(Fixture f, Guid server, string type, string ip, int count, string? user = null, string? trunk = null)
    {
        await using var db = f.Db();
        var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == f.Org);
        var projector = new GraphEventProjector(new GraphOptions());
        for (var i = 0; i < count; i++)
        {
            var attrs = new Dictionary<string, string>();
            if (user is not null) attrs["user"] = user;
            if (trunk is not null) attrs["trunk"] = trunk;
            await projector.ProjectAsync(db, new KellaEvent
            {
                OrganizationId = f.Org, ServerId = server, Ts = Now.AddMinutes(-30).AddSeconds(i), SourceIp = ip,
                Module = type.Split('.')[0], Type = type, Attrs = attrs,
            }, organization, CancellationToken.None);
        }
        await db.SaveChangesAsync();
    }

    private static async Task<Guid> NodeAsync(Fixture f, string key)
    {
        await using var db = f.Db();
        return (await db.GraphNodes.SingleAsync(n => n.Key == key)).Id;
    }

    [Fact]
    public async Task Blast_radius_answers_how_many_customers_share_the_mailbox_sending_ip_with_evidence_paths()
    {
        var f = await SeedAsync();
        var alice = await NodeAsync(f, "alice@a.test");
        await using var db = f.Db();
        var result = (await new GraphAnalysis(db).BlastRadiusAsync(new GraphQueryService.Scope(f.Org), alice, 4, CancellationToken.None))!;
        var names = result.Tenants.Select(t => t.Name).ToList();
        Assert.Contains("Customer B", names);
        Assert.Contains("Customer C", names);
        Assert.DoesNotContain("Customer D", names);
        var shared = Assert.Single(result.SharedSendingIps);
        Assert.Equal("203.0.113.11", shared.Ip);
        Assert.Equal(3, shared.Tenants);
        Assert.Equal(["Customer B", "Customer C"], shared.OtherTenants);
        var bob = result.Assets.Single(a => a.Key == "bob@b.test");
        Assert.Equal(alice, bob.Path[0].From);
        Assert.Equal(2, bob.Path.Count);
        Assert.All(result.Tenants, t => Assert.NotEmpty(t.Path));

        // A customer-restricted viewer sees only its own customer: no count of the others leaks.
        var own = (await new GraphAnalysis(db).BlastRadiusAsync(new GraphQueryService.Scope(f.Org, f.Tenants["A"]), alice, 6, CancellationToken.None))!;
        Assert.Equal(["Customer A"], own.Tenants.Select(t => t.Name));
        Assert.Equal(1, Assert.Single(own.SharedSendingIps).Tenants);
        Assert.Empty(Assert.Single(own.SharedSendingIps).OtherTenants);
    }

    [Fact]
    public async Task Exposure_shared_resources_and_impact_line_report_unknowns_honestly()
    {
        var f = await SeedAsync();
        await using var db = f.Db();
        var analysis = new GraphAnalysis(db);
        var exposure = await analysis.ExposureAsync(f.Org, CancellationToken.None);
        var mail1 = exposure.Single(r => r.Server == "mail-01");
        var postfix = mail1.Services.Single(s => s.Name == "postfix");
        Assert.Equal(("3.7.11", "likely-exposed-unverified"), (postfix.Version, postfix.Exposure));
        Assert.Equal("unknown", mail1.Services.Single(s => s.Name == "unknownd").Exposure);
        Assert.Equal(["203.0.113.10"], mail1.PublicIps);
        Assert.Equal(["Customer A", "Customer B", "Customer C"], mail1.Tenants);
        // No public IP known: exposure is unknown, never "not exposed".
        Assert.All(exposure.Single(r => r.Server == "mail-02").Services, s => Assert.Equal("unknown", s.Exposure));

        db.IpReputations.Add(new IpReputation { OrganizationId = f.Org, ServerId = f.Server1, Ip = "203.0.113.11", Listed = false });
        db.Incidents.Add(new Incident { OrganizationId = f.Org, ServerId = f.Server1, TenantId = f.Tenants["A"], Type = "mail", Title = "x", OpenedAt = Now });
        await db.SaveChangesAsync();
        var shared = await analysis.SharedResourcesAsync(f.Org, Now, CancellationToken.None);
        Assert.Equal(3, shared[0].Tenants);
        var sending = shared.Single(r => r.Key == "203.0.113.11");
        Assert.Equal((3, "not listed", 1), (sending.Tenants, sending.Reputation, sending.RecentIncidents));
        Assert.Equal("not checked", shared.Single(r => r.Key == "203.0.113.21").Reputation);

        var incident = await db.Incidents.SingleAsync();
        Assert.Equal("1 of 3 customers on mail-01 affected; shared sending IP 203.0.113.11 still clean",
            await analysis.ImpactLineAsync(incident, CancellationToken.None));
        incident.TenantId = null;
        Assert.StartsWith("Server-level incident; 3 customers are hosted on mail-01", await analysis.ImpactLineAsync(incident, CancellationToken.None));
    }

    [Fact]
    public async Task Campaigns_and_risk_scores_are_deterministic_and_explainable()
    {
        var f = await SeedAsync();
        await AttackAsync(f, f.Server1, EventTypes.MailAuthFailed, "198.51.100.66", 15, "alice@a.test");
        await AttackAsync(f, f.Server2, EventTypes.MailAuthFailed, "198.51.100.66", 5, "dave@d.test");
        await AttackAsync(f, f.Server1, EventTypes.SshAuthFailed, "198.51.100.77", 40);
        await using var db = f.Db();
        var analysis = new GraphAnalysis(db);
        var campaign = Assert.Single(await analysis.CampaignsAsync(f.Org, Now, TimeSpan.FromHours(24), CancellationToken.None));
        Assert.Equal(("198.51.100.66", 2, 2, 20L), (campaign.Ip, campaign.Tenants, campaign.Servers, campaign.Attempts));

        var first = await analysis.RiskScoresAsync(f.Org, Now, CancellationToken.None);
        var second = await analysis.RiskScoresAsync(f.Org, Now, CancellationToken.None);
        Assert.Equal(JsonSerializer.Serialize(first), JsonSerializer.Serialize(second));
        var mail1 = first.Single(s => s.Name == "mail-01");
        var mail2 = first.Single(s => s.Name == "mail-02");
        Assert.True(mail1.Score > mail2.Score);
        var attack = mail1.Contributions.Single(c => c.Factor == "attack");
        Assert.Contains("55 attack attempts", attack.Reason);
        Assert.Equal(2, attack.Edges.Count);
        Assert.Contains(first, s => s.Type == GraphTypes.Nodes.Tenant && s.Name == "Customer A" && s.Score >= mail1.Score);
    }

    [Fact]
    public async Task Graph_rules_emit_once_grow_with_evidence_and_respect_policy()
    {
        var f = await SeedAsync();
        await AttackAsync(f, f.Server1, EventTypes.MailAuthFailed, "198.51.100.66", 25, "alice@a.test");
        await AttackAsync(f, f.Server2, EventTypes.MailAuthFailed, "198.51.100.66", 5, "dave@d.test");
        await AttackAsync(f, f.Server1, EventTypes.VoiceSipAuthFailed, "198.51.100.88", 10, trunk: "trunk-a");
        List<GraphRollups.GraphFinding> findings;
        await using (var db = f.Db())
        {
            findings = await GraphRollups.EvaluateRulesAsync(db, await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == f.Org), Now, CancellationToken.None);
            await db.SaveChangesAsync();
        }
        Assert.Equal([GraphRule.Campaign, GraphRule.SharedIpMailboxAttack, GraphRule.SipExposedUnderAttack],
            findings.Select(x => x.Match.RuleCode).Order());
        Assert.All(findings, x => Assert.Empty(x.Match.Actions));
        var sip = findings.Single(x => x.Match.RuleCode == GraphRule.SipExposedUnderAttack);
        Assert.Equal(("asterisk", "203.0.113.10", "unrestricted"), (sip.Match.Evidence["pbx"], sip.Match.Evidence["publicIp"], sip.Match.Evidence["dialing"]));
        Assert.Equal(f.Tenants["A"], sip.Event.TenantId);
        Assert.Equal("3", findings.Single(x => x.Match.RuleCode == GraphRule.SharedIpMailboxAttack).Match.Evidence["customers"]);

        await using (var db = f.Db())
        {
            Assert.Empty(await GraphRollups.EvaluateRulesAsync(db, await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == f.Org), Now, CancellationToken.None));
            await db.SaveChangesAsync();
        }
        await AttackAsync(f, f.Server1, EventTypes.MailAuthFailed, "198.51.100.66", 1, "bob@b.test");
        await using (var db = f.Db())
        {
            var grown = await GraphRollups.EvaluateRulesAsync(db, await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == f.Org), Now, CancellationToken.None);
            Assert.Equal("3", Assert.Single(grown, x => x.Match.RuleCode == GraphRule.Campaign).Match.Evidence["customers"]);
        }

        // Disabled by policy, or the trunk has a dialing allowlist: nothing is emitted.
        var quiet = await SeedAsync(configure: o =>
        {
            o.Settings[RulePolicy.Key(GraphRule.Campaign, null)] = RulePolicy.Disabled;
            o.Settings[RulePolicy.Key(GraphRule.SharedIpMailboxAttack, null)] = RulePolicy.Disabled;
        });
        await AttackAsync(quiet, quiet.Server1, EventTypes.MailAuthFailed, "198.51.100.66", 25, "alice@a.test");
        await AttackAsync(quiet, quiet.Server2, EventTypes.MailAuthFailed, "198.51.100.66", 5, "dave@d.test");
        await AttackAsync(quiet, quiet.Server1, EventTypes.VoiceSipAuthFailed, "198.51.100.88", 10, trunk: "trunk-a");
        await using (var db = quiet.Db())
        {
            var organization = await db.Organizations.SingleAsync();
            var trunk = await db.Assets.SingleAsync(a => a.Kind == AssetKind.SipTrunk);
            organization.Settings = new(organization.Settings) { [$"voice.trunk:{trunk.Id:N}:allowed-prefixes"] = "880" };
            await db.SaveChangesAsync();
            Assert.Empty(await GraphRollups.EvaluateRulesAsync(db, organization, Now, CancellationToken.None));
        }
    }

    [Fact]
    public void Query_budget_limits_concurrent_queries_per_organization()
    {
        var budget = new GraphBudget(perOrganization: 1);
        var org = Guid.NewGuid();
        var lease = budget.TryEnter(org);
        Assert.NotNull(lease);
        Assert.Null(budget.TryEnter(org));
        Assert.NotNull(budget.TryEnter(Guid.NewGuid()));
        lease!.Dispose();
        lease.Dispose();
        Assert.NotNull(budget.TryEnter(org));
    }

    [Fact]
    public async Task Api_serves_materialized_analysis_and_campaigns_become_incidents()
    {
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:Postgres", "");
            b.UseSetting("Kella:RunPipelineInApi", "true");
            b.UseSetting("Kella:Monitoring:CheckIntervalSeconds", "3600");
            b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
            b.UseSetting("Kella:Jwt:SecureCookies", "false");
            b.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
            b.UseSetting("Kella:Commands:PrivateKey", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        });
        using var scope = factory.Services.CreateScope();
        var options = scope.ServiceProvider.GetRequiredService<DbContextOptions<KellaDbContext>>();
        var f = await SeedAsync(options);
        await AttackAsync(f, f.Server1, EventTypes.MailAuthFailed, "198.51.100.66", 25, "alice@a.test");
        await AttackAsync(f, f.Server2, EventTypes.MailAuthFailed, "198.51.100.66", 5, "dave@d.test");
        await factory.Services.GetRequiredService<GraphMaintenanceService>().ReconcileAsync(f.Org, "system", "test", CancellationToken.None);

        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(f.Org);
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var owner = new User { OrganizationId = f.Org, Email = $"g2-{Guid.NewGuid():N}@example.test", Name = "Owner", Role = UserRole.Owner };
        var viewer = new User { OrganizationId = f.Org, Email = $"g2v-{Guid.NewGuid():N}@example.test", Name = "Viewer", Role = UserRole.Viewer, TenantAccessId = f.Tenants["B"] };
        var tokens = scope.ServiceProvider.GetRequiredService<AuthTokens>();
        var ownerSession = tokens.CreateSession(owner);
        var viewerSession = tokens.CreateSession(viewer);
        db.AddRange(owner, viewer, ownerSession, viewerSession);
        await db.SaveChangesAsync();
        using var admin = factory.CreateClient();
        admin.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(owner, ownerSession));
        using var restricted = factory.CreateClient();
        restricted.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(viewer, viewerSession));

        var risk = await admin.GetFromJsonAsync<JsonElement>("/api/graph/risk?limit=2");
        Assert.True(risk.GetProperty("computedAt").ValueKind == JsonValueKind.String);
        Assert.Equal(2, risk.GetProperty("items").GetArrayLength());
        Assert.True(risk.GetProperty("total").GetInt32() > 2);
        var own = await restricted.GetFromJsonAsync<JsonElement>("/api/graph/risk");
        Assert.Equal(["Customer B"], own.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("name").GetString()));
        Assert.Equal(HttpStatusCode.Forbidden, (await restricted.GetAsync("/api/graph/shared")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await restricted.GetAsync("/api/graph/campaigns")).StatusCode);
        var exposure = await restricted.GetFromJsonAsync<JsonElement>("/api/graph/exposure");
        var row = Assert.Single(exposure.GetProperty("items").EnumerateArray());
        Assert.Equal(0, row.GetProperty("tenants").GetArrayLength());
        Assert.Equal([f.Tenants["B"]], row.GetProperty("tenantIds").EnumerateArray().Select(t => t.GetGuid()));
        var campaigns = await admin.GetFromJsonAsync<JsonElement>("/api/graph/campaigns");
        Assert.Equal("198.51.100.66", campaigns.GetProperty("items")[0].GetProperty("ip").GetString());
        var report = await admin.GetFromJsonAsync<JsonElement>("/api/graph/report");
        Assert.Equal("deterministic", report.GetProperty("kind").GetString());

        var alice = await NodeAsync(f, "alice@a.test");
        var blast = await admin.GetFromJsonAsync<JsonElement>($"/api/graph/nodes/{alice}/blast-radius");
        Assert.Equal(3, blast.GetProperty("sharedSendingIps")[0].GetProperty("tenants").GetInt32());

        var campaignIncident = await db.Incidents.AsNoTracking().SingleAsync(i => i.Type == $"{GraphRule.Campaign}:198.51.100.66");
        Assert.Equal(GraphRule.Campaign, campaignIncident.Subtype);
        Assert.True(await db.Incidents.AsNoTracking().AnyAsync(i => i.Subtype == GraphRule.SharedIpMailboxAttack && i.TenantId == f.Tenants["A"]));
        var detail = await admin.GetFromJsonAsync<JsonElement>($"/api/incidents/{campaignIncident.Id}");
        Assert.StartsWith("Server-level incident; 3 customers", detail.GetProperty("graph").GetProperty("impact").GetString());
        Assert.Contains(detail.GetProperty("graph").GetProperty("highlight").EnumerateArray(), v => v.GetString() != null);
    }
}
