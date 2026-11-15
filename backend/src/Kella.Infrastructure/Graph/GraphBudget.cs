using System.Collections.Concurrent;

namespace Kella.Infrastructure.Graph;

/// <summary>Per-organization limit on concurrent interactive graph queries (G2.7).</summary>
public sealed class GraphBudget(int perOrganization = 2)
{
    private readonly ConcurrentDictionary<Guid, SemaphoreSlim> _slots = new();

    /// <summary>Returns a lease, or null when the organization already runs its maximum number of graph queries.</summary>
    public IDisposable? TryEnter(Guid organizationId)
    {
        var slot = _slots.GetOrAdd(organizationId, _ => new SemaphoreSlim(perOrganization, perOrganization));
        return slot.Wait(0) ? new Lease(slot) : null;
    }

    private sealed class Lease(SemaphoreSlim slot) : IDisposable
    {
        private int _released;
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0) slot.Release();
        }
    }
}
