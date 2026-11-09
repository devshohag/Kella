using System.Runtime.CompilerServices;
using System.Threading.Channels;
using Kella.Core;
using Kella.Core.Domain;

namespace Kella.Infrastructure.Pipeline;

/// <summary>
/// Single-process event bus for development and Phase 0/1. Bounded so a flood cannot exhaust memory.
/// Non-durable local fallback only. Set Nats:Url to use JetStream across processes.
/// </summary>
public sealed class InProcessEventBus : IEventBus
{
    private readonly Channel<KellaEvent> _channel = Channel.CreateBounded<KellaEvent>(
        new BoundedChannelOptions(100_000) { FullMode = BoundedChannelFullMode.Wait, SingleReader = true });

    public ValueTask PublishAsync(KellaEvent evt, CancellationToken ct) => _channel.Writer.WriteAsync(evt, ct);

    public async IAsyncEnumerable<EventDelivery> SubscribeAsync([EnumeratorCancellation] CancellationToken ct)
    {
        await foreach (var evt in _channel.Reader.ReadAllAsync(ct))
            yield return new EventDelivery(evt, _ => ValueTask.CompletedTask);
    }
}
