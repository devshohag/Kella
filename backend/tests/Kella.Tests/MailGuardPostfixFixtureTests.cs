using System.Net;
using System.Diagnostics;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text.Json;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Configurations;
using DotNet.Testcontainers.Containers;
using DotNet.Testcontainers.Images;
using Kella.Api;
using Kella.Api.Auth;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Rules;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Security;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Xunit.Abstractions;

namespace Kella.Tests;

/// <summary>
/// ROADMAP 3.4–3.8 integration fixture: a disposable Postfix 3.7 + Dovecot 2.3 host
/// (agent/fixtures/mail) runs the real Linux agent against this API. Mail submitted
/// over SMTP and sendmail produces real log lines; the agent uploads them, rules
/// detect, signed commands change the live Postfix/Dovecot configuration and the
/// incident timeline records each step. Requires Docker with host networking (Linux).
/// </summary>
public class MailGuardPostfixFixtureTests(ITestOutputHelper output)
{
    private const string Alice = "alice@tenant-a.test";
    private const string AlicePassword = "alice-fixture-password";
    private const string Bob = "bob@tenant-b.test";
    private const string BobPassword = "bob-fixture-password";

    [Fact]
    public async Task Mail_events_flow_from_postfix_to_detection_containment_and_incident_timeline()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(15));
        var ct = timeout.Token;
        var port = FreePort();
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
        factory.UseKestrel(options => options.Listen(IPAddress.Loopback, port));
        factory.StartServer();
        var publicKey = factory.Services.GetRequiredService<CommandSigner>().PublicKeyBase64;

        var bridge = OperatingSystem.IsWindows() || OperatingSystem.IsMacOS();
        if (bridge) await TestcontainersSettings.ExposeHostPortsAsync((ushort)port, ct);
        var prebuilt = Environment.GetEnvironmentVariable("KELLA_TEST_MAIL_IMAGE");
        ContainerBuilder container;
        if (string.IsNullOrWhiteSpace(prebuilt))
        {
            var image = new ImageFromDockerfileBuilder()
                .WithDockerfileDirectory(Path.Combine(RepositoryRoot(), "agent"))
                .WithDockerfile("fixtures/mail/Dockerfile")
                .WithName("kella-mail-fixture:test")
                .WithCleanUp(false)
                .Build();
            await image.CreateAsync(ct);
            container = new ContainerBuilder(image);
        }
        else container = new ContainerBuilder(prebuilt);

        var apiHost = bridge ? "host.testcontainers.internal" : "127.0.0.1";
        await using var mail = container
            .WithEnvironment("KELLA_CLOUD_URL", $"http://{apiHost}:{port}")
            .WithEnvironment("KELLA_ENROLLMENT_KEY", DatabaseSeeder.DevEnrollmentKey)
            .WithEnvironment("KELLA_COMMAND_PUBLIC_KEY", publicKey)
            .WithCreateParameterModifier(p =>
            {
                if (!bridge) p.HostConfig!.NetworkMode = "host";
                // Like root on a real host, the agent reads /proc/<pid>/exe of Postfix's master.
                p.HostConfig!.CapAdd = ["SYS_PTRACE"];
            })
            .WithWaitStrategy(Wait.ForUnixContainer().UntilFileExists("/var/lib/kella/token", FileSystem.Container))
            .Build();
        await mail.StartAsync(ct);

        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<KellaDbContext>();
        var server = await Until(async () => await db.Servers.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(ct), ct, "agent enrollment");
        var org = server.OrganizationId;
        scope.ServiceProvider.GetRequiredService<OrgContext>().Set(org);

        // Customer ownership: each mailbox belongs to a different customer on the same server.
        var tenantA = new Tenant { OrganizationId = org, Name = "Tenant A" };
        var tenantB = new Tenant { OrganizationId = org, Name = "Tenant B" };
        var owner = new User { OrganizationId = org, Email = $"mail-owner-{Guid.NewGuid():N}@example.test", Name = "Owner", Role = UserRole.Owner };
        var tenantBViewer = new User
        {
            OrganizationId = org, Email = $"tenant-b-{Guid.NewGuid():N}@example.test", Name = "Tenant B",
            Role = UserRole.Viewer, TenantAccessId = tenantB.Id,
        };
        db.AddRange(tenantA, tenantB, owner, tenantBViewer,
            new Asset { OrganizationId = org, TenantId = tenantA.Id, ServerId = server.Id, Kind = AssetKind.Mailbox, Identifier = Alice },
            new Asset { OrganizationId = org, TenantId = tenantB.Id, ServerId = server.Id, Kind = AssetKind.Mailbox, Identifier = Bob });
        var tokens = scope.ServiceProvider.GetRequiredService<AuthTokens>();
        var ownerSession = tokens.CreateSession(owner);
        var viewerSession = tokens.CreateSession(tenantBViewer);
        db.AddRange(ownerSession, viewerSession);
        await db.SaveChangesAsync(ct);
        using var dashboard = factory.CreateClient();
        dashboard.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(owner, ownerSession));
        using var tenantBDashboard = factory.CreateClient();
        tenantBDashboard.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", tokens.CreateAccessToken(tenantBViewer, viewerSession));

        // Customer-owned mailboxes are alert-only until their owner enables containment.
        using (var policy = await dashboard.PutAsJsonAsync(
            $"/api/settings/actions/rules/mail.outbound_spike?tenantId={tenantA.Id}", new { mode = "enforce" }, ct))
            policy.EnsureSuccessStatusCode();

        var capabilities = "";
        await Until(async () =>
        {
            var current = (await db.Servers.IgnoreQueryFilters().AsNoTracking().SingleAsync(s => s.Id == server.Id, ct)).Capabilities;
            capabilities = string.Join(", ", current.Select(c => $"{c.Key}={c.Value}"));
            return current.GetValueOrDefault("executor.sender") == "available" ? true : (bool?)null;
        }, ct, "sender hold capability", () => capabilities);

        // Benign traffic: a normal customer, unauthenticated inbound delivery, and a forged sender that Postfix refuses.
        Assert.Equal(20, CountOk(await Exec(mail, ct, "smtp", Bob, BobPassword, Bob, "20")));
        Assert.Equal(20, CountOk(await Exec(mail, ct, "open", "partner@outside.example", "root@localhost", "20")));
        var forged = await Exec(mail, ct, "smtp", Alice, AlicePassword, Bob, "1");
        Assert.Contains("not owned by user alice@tenant-a.test", forged);

        // Restart recovery: the agent stops mid-burst and resumes from its saved log position.
        var ingestClock = Stopwatch.StartNew();
        Assert.Equal(60, CountOk(await Exec(mail, ct, "smtp", Alice, AlicePassword, Alice, "60")));
        await QueuedCount(db, server.Id, Alice, 60, ct);
        ingestClock.Stop();
        var recoveryClock = Stopwatch.StartNew();
        await Shell(mail, ct, "pkill -x kella-agent");
        Assert.Equal(50, CountOk(await Exec(mail, ct, "smtp", Alice, AlicePassword, Alice, "50")));
        await QueuedCount(db, server.Id, Alice, 110, ct);
        recoveryClock.Stop();
        var agentRss = (await Shell(mail, ct, "ps -C kella-agent -o rss=")).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
            .Select(int.Parse).Max();
        var postfixRss = (await Shell(mail, ct, "ps -C master -o rss=")).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
            .Select(int.Parse).Max();
        output.WriteLine($"Linux agent RSS {agentRss} KiB; Postfix master RSS {postfixRss} KiB; " +
            $"60 SMTP deliveries through database ingest {ingestClock.Elapsed.TotalSeconds:F2}s; " +
            $"agent restart plus 50-message replay {recoveryClock.Elapsed.TotalSeconds:F2}s.");
        Assert.InRange(agentRss, 1, 50 * 1024 - 1);

        var spike = await Until(async () => await db.Findings.AsNoTracking()
            .FirstOrDefaultAsync(f => f.RuleCode == "mail.outbound_spike" && f.IncidentId != null, ct), ct, "outbound spike finding");
        var incident = await db.Incidents.AsNoTracking().SingleAsync(i => i.Id == spike.IncidentId, ct);
        Assert.Equal(tenantA.Id, incident.TenantId);
        Assert.False(await db.Findings.AsNoTracking().AnyAsync(f => f.Id != spike.Id && f.RuleCode.StartsWith("mail.") &&
            f.RuleCode != MailQueueGrowthRule.RuleCode, ct));
        var bobEvents = (await MailQueued(db, server.Id, ct)).Where(e => e.Attrs.GetValueOrDefault("sasl_username") == Bob).ToList();
        Assert.Equal(20, bobEvents.Count);
        Assert.All(bobEvents, e => Assert.Equal(tenantB.Id, e.TenantId));
        var unauthenticated = (await MailQueued(db, server.Id, ct)).Count(e => e.Attrs.GetValueOrDefault("sender") == "partner@outside.example");
        Assert.Equal(20, unauthenticated);
        var tenantBView = await tenantBDashboard.GetFromJsonAsync<JsonElement>("/api/incidents", ct);
        Assert.DoesNotContain(incident.Id.ToString(), tenantBView.GetRawText());

        // Containment: the hold reaches the live Postfix map and freezes mail already queued.
        var hold = await Until(async () => await db.Actions.AsNoTracking()
            .FirstOrDefaultAsync(a => a.IncidentId == incident.Id && a.Kind == ActionKinds.HoldSender, ct), ct, "hold action");
        if (hold.Status == ActionStatus.PendingApproval)
            (await dashboard.PostAsJsonAsync($"/api/actions/{hold.Id}/approve", new { confirmDestructive = true }, ct)).EnsureSuccessStatusCode();
        await ActionStatusIs(db, hold.Id, ActionStatus.Succeeded, ct);
        Assert.Contains($"{Alice} HOLD Kella managed", await Shell(mail, ct, "cat /etc/postfix/sender_access"));
        var queue = await Queue(mail, ct);
        Assert.DoesNotContain(queue, q => q.Sender == Alice && q.Queue != "hold");
        Assert.Contains(queue, q => q.Sender == Alice && q.Queue == "hold");
        Assert.Equal(1, CountOk(await Exec(mail, ct, "smtp", Alice, AlicePassword, Alice, "1")));
        Assert.Equal(111, (await Queue(mail, ct)).Count(q => q.Sender == Alice && q.Queue == "hold"));
        Assert.Contains(queue, q => q.Sender == Bob && q.Queue != "hold");

        // Approval-controlled purge of exactly one held message.
        var purgeTarget = (await Queue(mail, ct)).First(q => q.Sender == Alice && q.Queue == "hold").Id;
        var purge = await RequestRemediation(dashboard, hold.Id, ActionKinds.DeleteHeldMessages, purgeTarget, ct);
        (await dashboard.PostAsJsonAsync($"/api/actions/{purge}/approve", new { confirmDestructive = true }, ct)).EnsureSuccessStatusCode();
        await ActionStatusIs(db, purge, ActionStatus.Succeeded, ct);
        queue = await Queue(mail, ct);
        Assert.DoesNotContain(queue, q => q.Id == purgeTarget);
        Assert.Equal(110, queue.Count(q => q.Sender == Alice && q.Queue == "hold"));

        // Credential reset: the old password stops working; the other customer is untouched.
        var reset = await RequestRemediation(dashboard, hold.Id, ActionKinds.ResetMailboxPassword, null, ct);
        (await dashboard.PostAsJsonAsync($"/api/actions/{reset}/approve", new { confirmDestructive = true }, ct)).EnsureSuccessStatusCode();
        await ActionStatusIs(db, reset, ActionStatus.Succeeded, ct);
        Assert.Contains("SMTPAuthenticationError", await Shell(mail, ct, "python3 /fixture/send.py smtp " +
            $"{Alice} {AlicePassword} {Alice} 1 2>&1 || true"));
        Assert.Equal(1, CountOk(await Exec(mail, ct, "smtp", Bob, BobPassword, Bob, "1")));

        // Release: the map entry goes first, then every held message from the sender is released.
        (await dashboard.PostAsync($"/api/actions/{hold.Id}/release", null, ct)).EnsureSuccessStatusCode();
        var release = await Until(async () => await db.Actions.AsNoTracking()
            .FirstOrDefaultAsync(a => a.IncidentId == incident.Id && a.Kind == ActionKinds.ReleaseSender, ct), ct, "release action");
        await ActionStatusIs(db, release.Id, ActionStatus.Succeeded, ct);
        Assert.DoesNotContain(Alice, await Shell(mail, ct, "cat /etc/postfix/sender_access"));
        Assert.DoesNotContain(await Queue(mail, ct), q => q.Queue == "hold");

        // Local submissions (PHP mail()) alert without any sender action.
        Assert.Equal(101, CountOk(await Exec(mail, ct, "local", "101")));
        var local = await Until(async () => await db.Findings.AsNoTracking()
            .FirstOrDefaultAsync(f => f.RuleCode == MailLocalSubmissionSpikeRule.RuleCode, ct), ct, "local submission finding");
        Assert.Equal("33", local.Evidence["uid"]);
        Assert.False(await db.Actions.AsNoTracking().AnyAsync(a => a.IncidentId == local.IncidentId, ct));

        // The incident timeline holds the detection and every action outcome.
        var detail = await dashboard.GetFromJsonAsync<JsonElement>($"/api/incidents/{incident.Id}", ct);
        var text = detail.GetRawText();
        Assert.Contains("mail.outbound_spike", text);
        foreach (var id in new[] { hold.Id, purge, reset, release.Id }) Assert.Contains(id.ToString(), text);
    }

    private sealed record QueueItem(string Id, string Queue, string Sender);

    private static async Task<List<QueueItem>> Queue(IContainer mail, CancellationToken ct)
    {
        var output = await Shell(mail, ct, "postqueue -j");
        return output.Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line =>
        {
            using var json = JsonDocument.Parse(line);
            var root = json.RootElement;
            return new QueueItem(root.GetProperty("queue_id").GetString()!, root.GetProperty("queue_name").GetString()!,
                root.GetProperty("sender").GetString()!);
        }).ToList();
    }

    private static async Task<Guid> RequestRemediation(HttpClient dashboard, Guid hold, string kind, string? queueId, CancellationToken ct)
    {
        using var response = await dashboard.PostAsJsonAsync($"/api/actions/{hold}/mail-remediation",
            new { kind, queueId }, ct);
        response.EnsureSuccessStatusCode();
        return (await response.Content.ReadFromJsonAsync<JsonElement>(ct)).GetProperty("id").GetGuid();
    }

    private static async Task ActionStatusIs(KellaDbContext db, Guid id, ActionStatus status, CancellationToken ct)
    {
        var action = await Until(async () =>
        {
            var current = await db.Actions.AsNoTracking().SingleAsync(a => a.Id == id, ct);
            return current.Status is ActionStatus.Succeeded or ActionStatus.Failed or ActionStatus.Expired ? current : null;
        }, ct, $"action {id}");
        Assert.True(action.Status == status, $"{action.Kind} ended {action.Status}: {action.ResultJson}");
    }

    private static async Task<List<KellaEvent>> MailQueued(KellaDbContext db, Guid server, CancellationToken ct) =>
        await db.Events.IgnoreQueryFilters().AsNoTracking()
            .Where(e => e.ServerId == server && e.Type == EventTypes.MailMessageQueued).ToListAsync(ct);

    private static Task QueuedCount(KellaDbContext db, Guid server, string mailbox, int expected, CancellationToken ct) =>
        Until(async () =>
        {
            var count = (await MailQueued(db, server, ct)).Count(e => e.Attrs.GetValueOrDefault("sasl_username") == mailbox);
            Assert.True(count <= expected, $"{count} queue events for {mailbox}; expected exactly {expected}");
            return count == expected ? true : (bool?)null;
        }, ct, $"{expected} queue events for {mailbox}");

    private static async Task<string> Exec(IContainer mail, CancellationToken ct, params string[] args) =>
        await Shell(mail, ct, "python3 /fixture/send.py " + string.Join(' ', args));

    private static async Task<string> Shell(IContainer mail, CancellationToken ct, string command)
    {
        var result = await mail.ExecAsync(["sh", "-c", command], ct);
        return result.Stdout + result.Stderr;
    }

    private static int CountOk(string output) =>
        output.Split('\n').Count(line => line.Trim() == "ok");

    private static async Task<T> Until<T>(Func<Task<T?>> probe, CancellationToken ct, string what) where T : class
    {
        var deadline = DateTimeOffset.UtcNow.AddMinutes(3);
        while (true)
        {
            if (await probe() is { } value) return value;
            if (ct.IsCancellationRequested || DateTimeOffset.UtcNow > deadline) throw new TimeoutException($"Timed out waiting for {what}.");
            await Task.Delay(500, CancellationToken.None);
        }
    }

    private static async Task<bool> Until(Func<Task<bool?>> probe, CancellationToken ct, string what, Func<string>? state = null)
    {
        var deadline = DateTimeOffset.UtcNow.AddMinutes(3);
        while (true)
        {
            if (await probe() is true) return true;
            if (ct.IsCancellationRequested || DateTimeOffset.UtcNow > deadline)
                throw new TimeoutException($"Timed out waiting for {what}. {state?.Invoke()}");
            await Task.Delay(500, CancellationToken.None);
        }
    }

    private static int FreePort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static string RepositoryRoot()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "agent", "go.mod")))
            directory = directory.Parent;
        return directory?.FullName ?? throw new DirectoryNotFoundException("Repository root not found.");
    }
}
