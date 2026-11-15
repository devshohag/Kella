using System.Net;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Graph;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;

namespace Kella.Infrastructure.Graph;

/// <summary>
/// Projects processed telemetry into the graph (G1.3, G1.4). The rule engine calls this once per
/// event receipt inside the same SaveChanges that records the event as processed, so a replayed or
/// duplicate delivery never inflates an aggregate. Attacks become one attacked_by edge per target
/// and attacker with a count, not one row per event.
/// </summary>
public sealed class GraphEventProjector(GraphOptions options)
{
    private static readonly HashSet<string> Projected =
    [
        EventTypes.SshAuthFailed, EventTypes.WindowsRdpFailed, EventTypes.MailAuthFailed,
        EventTypes.VoiceSipAuthFailed, EventTypes.MailAuthSucceeded,
        EventTypes.DockerInventory, EventTypes.DockerVulnerability, EventTypes.DockerScanner, EventTypes.DockerLifecycle,
    ];
    private static readonly HashSet<string> Containers =
        [EventTypes.DockerInventory, EventTypes.DockerVulnerability, EventTypes.DockerScanner, EventTypes.DockerLifecycle];

    public static bool Handles(string eventType) => Projected.Contains(eventType);

    public async Task ProjectAsync(KellaDbContext db, KellaEvent evt, Organization organization, CancellationToken ct)
    {
        if (!GraphOptions.Enabled(organization.Settings) || !Handles(evt.Type)) return;
        if (Containers.Contains(evt.Type))
        {
            await ProjectContainerAsync(db, evt, organization, ct);
            return;
        }
        if (!IPAddress.TryParse(evt.SourceIp, out var source)) return;
        var ip = source.IsIPv4MappedToIPv6 ? source.MapToIPv4().ToString() : source.ToString();
        var writer = new GraphWriter(db, organization.Id, options, evt.Ts);
        var server = await writer.FindNodeAsync(GraphTypes.Nodes.Server, evt.ServerId.ToString("D"), ct);
        if (server is null || server.RemovedAt is not null) return; // Inventory arrives through backfill/reconciliation.

        if (evt.Type == EventTypes.MailAuthSucceeded)
        {
            if (await MailboxAsync(writer, evt, ct) is not { } mailbox) return;
            var address = await writer.NodeAsync(GraphTypes.Nodes.IpAddress, ip, GraphWriter.Events, null, null, null, ct);
            if (address is not null)
                await writer.EdgeAsync(GraphTypes.Edges.LoggedInFrom, mailbox, address, GraphWriter.Events, aggregate: true, ct);
            return;
        }

        var target = evt.Type switch
        {
            EventTypes.MailAuthFailed => await MailboxAsync(writer, evt, ct) ?? server,
            EventTypes.VoiceSipAuthFailed when evt.Attrs.GetValueOrDefault("trunk") is { Length: > 0 } trunk =>
                await ActiveAsync(writer, GraphTypes.Nodes.SipTrunk, trunk, ct) ?? server,
            _ => server,
        };
        var attacker = await writer.NodeAsync(GraphTypes.Nodes.AttackerIp, ip, GraphWriter.Events, null, null, null, ct);
        if (attacker is null) return;
        await writer.EdgeAsync(GraphTypes.Edges.AttackedBy, target, attacker, GraphWriter.Events, aggregate: true, ct,
            new Dictionary<string, string> { ["guard"] = evt.Module });
    }

    /// <summary>
    /// G4.1: Docker inventory, Trivy findings and scanner status. A vulnerability node is shared per advisory
    /// and package; each affected container has one has_vuln edge with installed and fixed versions and a
    /// remediation state. Scanner status is kept on the server so an unavailable scanner shows as unknown.
    /// </summary>
    private async Task ProjectContainerAsync(KellaDbContext db, KellaEvent evt, Organization organization, CancellationToken ct)
    {
        var writer = new GraphWriter(db, organization.Id, options, evt.Ts);
        var server = await writer.FindNodeAsync(GraphTypes.Nodes.Server, evt.ServerId.ToString("D"), ct);
        if (server is null || server.RemovedAt is not null) return;
        if (evt.Type == EventTypes.DockerScanner)
        {
            server.Properties = new(server.Properties)
            {
                ["scanner.trivy"] = evt.Attrs.GetValueOrDefault("status") ?? "unknown",
                ["scanner.trivy.at"] = evt.Ts.ToString("O"),
            };
            if (evt.Attrs.GetValueOrDefault("status") == "available" && evt.Attrs.GetValueOrDefault("digest") is { } digest)
            {
                var hosted = await db.GraphEdges.IgnoreQueryFilters().Where(e => e.OrganizationId == organization.Id &&
                    e.Type == GraphTypes.Edges.HostedOn && e.ToId == server.Id).Select(e => e.FromId).ToListAsync(ct);
                foreach (var container in await db.GraphNodes.IgnoreQueryFilters().Where(n => hosted.Contains(n.Id) &&
                             n.Type == GraphTypes.Nodes.Container).ToListAsync(ct))
                    if (container.Properties.GetValueOrDefault("digest") == digest)
                        container.Properties = new(container.Properties) { ["scannedAt"] = evt.Ts.ToString("O") };
            }
            return;
        }
        if (evt.Attrs.GetValueOrDefault("container") is not { Length: > 0 } name) return;
        var key = $"{evt.ServerId:D}:{name}";
        if (evt.Type == EventTypes.DockerLifecycle)
        {
            if (evt.Attrs.GetValueOrDefault("activity") == "destroy" && await writer.FindNodeAsync(GraphTypes.Nodes.Container, key, ct) is { } gone)
            {
                gone.RemovedAt = evt.Ts;
                db.GraphEdges.RemoveRange(await db.GraphEdges.IgnoreQueryFilters()
                    .Where(e => e.OrganizationId == organization.Id && (e.FromId == gone.Id || e.ToId == gone.Id)).ToListAsync(ct));
            }
            return;
        }
        var properties = new Dictionary<string, string> { ["name"] = name };
        foreach (var attr in new[] { "image", "digest", "ports", "broadPorts", "privileged", "hostNetwork" })
            if (evt.Attrs.GetValueOrDefault(attr) is { Length: > 0 } value) properties[attr] = value;
        var containerNode = await writer.NodeAsync(GraphTypes.Nodes.Container, key, GraphWriter.Events, properties, server.TenantId, null, ct);
        if (containerNode is null) return;
        foreach (var (attr, value) in properties)
            if (containerNode.Properties.GetValueOrDefault(attr) != value)
                containerNode.Properties = new(containerNode.Properties) { [attr] = value };
        await writer.EdgeAsync(GraphTypes.Edges.HostedOn, containerNode, server, GraphWriter.Events, aggregate: false, ct);
        if (evt.Type != EventTypes.DockerVulnerability) return;
        var advisory = evt.Attrs["advisory"];
        var package = evt.Attrs["package"];
        var vulnerability = await writer.NodeAsync(GraphTypes.Nodes.Vulnerability, $"{advisory}|{package}", GraphWriter.Events,
            new Dictionary<string, string> { ["advisory"] = advisory, ["package"] = package, ["severity"] = evt.Attrs.GetValueOrDefault("risk") ?? "unknown" },
            null, null, ct);
        if (vulnerability is null) return;
        var edge = await writer.EdgeAsync(GraphTypes.Edges.HasVuln, containerNode, vulnerability, GraphWriter.Events, aggregate: false, ct,
            new Dictionary<string, string>
            {
                ["installed"] = evt.Attrs["installed"], ["fixed"] = evt.Attrs.GetValueOrDefault("fixed") ?? "",
                ["scanner"] = "trivy", ["digest"] = evt.Attrs.GetValueOrDefault("digest") ?? "",
            });
        // A finding reported again re-opens a fix that was believed verified.
        if (edge is not null && edge.Properties.GetValueOrDefault("state") is null or "fixed-verified")
            edge.Properties = new(edge.Properties) { ["state"] = "open" };
    }

    private static Task<GraphNode?> MailboxAsync(GraphWriter writer, KellaEvent evt, CancellationToken ct) =>
        evt.Attrs.GetValueOrDefault("user") is { Length: > 0 } user
            ? ActiveAsync(writer, GraphTypes.Nodes.Mailbox, GraphInventory.Normalize(user), ct)
            : Task.FromResult<GraphNode?>(null);

    private static async Task<GraphNode?> ActiveAsync(GraphWriter writer, string type, string key, CancellationToken ct) =>
        await writer.FindNodeAsync(type, key, ct) is { RemovedAt: null } node ? node : null;

    /// <summary>Drops pending graph changes, e.g. after another worker inserted the same node first.</summary>
    public static bool DiscardPending(KellaDbContext db)
    {
        var pending = db.ChangeTracker.Entries()
            .Where(e => e.Entity is GraphNode or GraphEdge or GraphState && e.State != EntityState.Unchanged).ToList();
        foreach (var entry in pending) entry.State = EntityState.Detached;
        return pending.Count > 0;
    }
}
