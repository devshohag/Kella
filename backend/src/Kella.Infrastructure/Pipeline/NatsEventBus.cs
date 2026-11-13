using System.Runtime.CompilerServices;
using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;
using NATS.Client.Core;
using NATS.Client.JetStream;
using NATS.Client.JetStream.Models;

namespace Kella.Infrastructure.Pipeline;

/// <summary>File-backed JetStream stream; acknowledge only after rule processing and event storage.</summary>
public sealed class NatsEventBus(string url, TimeSpan? ackWait = null) : IEventBus, IAsyncDisposable
{
    private readonly NatsConnection _connection = new(new NatsOpts { Url = url });
    private readonly SemaphoreSlim _gate = new(1, 1);
    private INatsJSContext? _context;
    public const string Stream = "KELLA_EVENTS";
    public const string Subject = "kella.events";
    public const string DeadLetterStream = "KELLA_EVENT_DEAD_LETTERS";
    public const string DeadLetterSubject = "kella.events.dead";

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
            await context.CreateOrUpdateStreamAsync(new StreamConfig(DeadLetterStream, [DeadLetterSubject])
            {
                Storage = StreamConfigStorage.File,
                Discard = StreamConfigDiscard.New,
                MaxBytes = 128L * 1024 * 1024,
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
            AckWait = ackWait ?? TimeSpan.FromMinutes(5),
            MaxAckPending = 1,
        }, cancellationToken: ct);
        await foreach (var message in consumer.ConsumeAsync<byte[]>(cancellationToken: ct))
        {
            KellaEvent? evt;
            try
            {
                evt = message.Data is null ? null : JsonSerializer.Deserialize<KellaEvent>(message.Data);
            }
            catch (JsonException)
            {
                evt = null;
            }
            if (evt is null || evt.Id == Guid.Empty || evt.OrganizationId == Guid.Empty ||
                evt.ServerId == Guid.Empty || string.IsNullOrWhiteSpace(evt.Type) || evt.Attrs is null)
            {
                var metadata = message.Metadata ?? throw new InvalidDataException("Missing JetStream metadata.");
                var ack = await context.PublishAsync(DeadLetterSubject, message.Data ?? [],
                    opts: new NatsJSPubOpts { MsgId = $"{Stream}:{metadata.Sequence.Stream}" }, cancellationToken: ct);
                if (!ack.Duplicate) ack.EnsureSuccess();
                await message.AckAsync(cancellationToken: ct);
                continue;
            }
            yield return new EventDelivery(evt, token => message.AckAsync(cancellationToken: token));
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _connection.DisposeAsync();
        _gate.Dispose();
    }
}
