using System.Runtime.CompilerServices;
using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;
using NATS.Client.Core;
using NATS.Client.JetStream;
using NATS.Client.JetStream.Models;

namespace Kella.Infrastructure.Pipeline;

/// <summary>File-backed JetStream stream; acknowledge only after rule processing and event storage.</summary>
public sealed class NatsEventBus(string url) : IEventBus, IAsyncDisposable
{
    private readonly NatsConnection _connection = new(new NatsOpts { Url = url });
    private readonly SemaphoreSlim _gate = new(1, 1);
    private INatsJSContext? _context;
    public const string Stream = "KELLA_EVENTS";
    public const string Subject = "kella.events";

    private async Task<INatsJSContext> ContextAsync(CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            if (_context is not null) return _context;
            var context = new NatsJSContext(_connection);
            await context.CreateOrUpdateStreamAsync(new StreamConfig(Stream, [Subject])
            {
                Storage = StreamConfigStorage.File,
                Retention = StreamConfigRetention.Workqueue,
                Discard = StreamConfigDiscard.New,
                MaxBytes = 1024L * 1024 * 1024,
            }, cancellationToken: ct);
            return _context = context;
        }
        finally { _gate.Release(); }
    }

    public async ValueTask PublishAsync(KellaEvent evt, CancellationToken ct)
    {
        var context = await ContextAsync(ct);
        var ack = await context.PublishAsync(Subject, JsonSerializer.SerializeToUtf8Bytes(evt),
            opts: new NatsJSPubOpts { MsgId = $"{evt.OrganizationId}:{evt.Id}" }, cancellationToken: ct);
        // JetStream has already persisted this identity when the agent retries a lost HTTP response.
        if (!ack.Duplicate) ack.EnsureSuccess();
    }

    public async IAsyncEnumerable<EventDelivery> SubscribeAsync([EnumeratorCancellation] CancellationToken ct)
    {
        var context = await ContextAsync(ct);
        var consumer = await context.CreateOrUpdateConsumerAsync(Stream, new ConsumerConfig("kella-rule-engine")
        {
            AckPolicy = ConsumerConfigAckPolicy.Explicit,
            AckWait = TimeSpan.FromMinutes(5),
            MaxAckPending = 1,
        }, cancellationToken: ct);
        await foreach (var message in consumer.ConsumeAsync<byte[]>(cancellationToken: ct))
        {
            var evt = JsonSerializer.Deserialize<KellaEvent>(message.Data!)
                ?? throw new InvalidDataException("Empty event in JetStream.");
            yield return new EventDelivery(evt, token => message.AckAsync(cancellationToken: token));
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _connection.DisposeAsync();
        _gate.Dispose();
    }
}
