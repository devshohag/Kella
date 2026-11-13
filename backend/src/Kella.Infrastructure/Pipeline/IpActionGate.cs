using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using Kella.Core.Actions;
using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;

namespace Kella.Infrastructure.Pipeline;

public static class IpActionGate
{
    public static Task<IDbContextTransaction?> LockServerAsync(KellaDbContext db, Guid serverId, CancellationToken ct) =>
        LockAsync(db, serverId, 0, ct);

    public static Task<IDbContextTransaction?> LockDeliveryAsync(KellaDbContext db, Guid organizationId, CancellationToken ct) =>
        LockAsync(db, organizationId, 1, ct);

    private static async Task<IDbContextTransaction?> LockAsync(KellaDbContext db, Guid id, long domain, CancellationToken ct)
    {
        if (!db.Database.IsNpgsql()) return null;
        var key = (BinaryPrimitives.ReadInt64BigEndian(SHA256.HashData(id.ToByteArray())) & ~1L) | domain;
        var transaction = await db.Database.BeginTransactionAsync(ct);
        try
        {
            await db.Database.ExecuteSqlInterpolatedAsync($"SELECT pg_advisory_xact_lock({key})", ct);
            return transaction;
        }
        catch
        {
            await transaction.DisposeAsync();
            throw;
        }
    }

    public static async Task<bool> HasPendingUnblockAsync(KellaDbContext db, Guid serverId, string ip, CancellationToken ct)
    {
        if (!IPAddress.TryParse(ip, out var target)) return false;
        var actions = await (from action in db.Actions.AsNoTracking()
            join command in db.AgentCommands on action.Id equals command.ActionId
            where action.ServerId == serverId && command.ServerId == serverId &&
                action.Kind == ActionKinds.UnblockIp && command.AckedAt == null &&
                (command.Status == "queued" || command.FetchedAt != null)
            select action).ToListAsync(ct);
        return actions.Any(action => action.Params.TryGetValue("ip", out var address) &&
            IPAddress.TryParse(address, out var parsed) && parsed.Equals(target));
    }
}
