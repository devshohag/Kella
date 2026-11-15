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
    ];

    public static bool Handles(string eventType) => Projected.Contains(eventType);

    public async Task ProjectAsync(KellaDbContext db, KellaEvent evt, Organization organization, CancellationToken ct)
    {
        if (!GraphOptions.Enabled(organization.Settings) || !Handles(evt.Type) ||
            !IPAddress.TryParse(evt.SourceIp, out var source)) return;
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
