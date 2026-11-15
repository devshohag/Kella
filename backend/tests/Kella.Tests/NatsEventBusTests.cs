using DotNet.Testcontainers.Builders;
using Kella.Core.Domain;
using Kella.Infrastructure.Pipeline;
using NATS.Client.Core;
using NATS.Client.JetStream;

namespace Kella.Tests;

public sealed class NatsEventBusTests
{
    [Fact]
    public async Task Events_survive_publisher_and_broker_restart_and_are_removed_only_after_ack()
    {
        await using var server = new ContainerBuilder("nats:2.10-alpine")
            .WithCommand("-js", "-sd", "/data")
            .WithPortBinding(4222, true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilMessageIsLogged("Server is ready"))
            .Build();
        await server.StartAsync();
        string Url() => $"nats://{server.Hostname}:{server.GetMappedPublicPort(4222)}";
        var evt = new KellaEvent { OrganizationId = Guid.NewGuid(), ServerId = Guid.NewGuid(), Ts = DateTimeOffset.UtcNow,
            Module = "server", Type = "server.heartbeat", Attrs = new() { ["uptimeSec"] = "10" } };
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        await using (var publisher = new NatsEventBus(Url()))
        {
            await publisher.PublishAsync(evt, timeout.Token);
            await publisher.PublishAsync(evt, timeout.Token); // Same wire identity must not create a second delivery.
        }
        await server.StopAsync(timeout.Token);
        await server.StartAsync(timeout.Token);
        // The readiness message from the first start is still in the log, so wait for the restarted broker itself.
        while (true)
        {
            try
            {
                await using var probe = new NatsConnection(new NatsOpts { Url = Url() });
                await probe.ConnectAsync();
                await new NatsJSContext(probe).GetStreamAsync(NatsEventBus.DeadLetterStream, cancellationToken: timeout.Token);
                break;
            }
            catch (Exception) when (!timeout.IsCancellationRequested)
            {
                await Task.Delay(200, timeout.Token);
            }
        }
        await using (var connection = new NatsConnection(new NatsOpts { Url = Url() }))
        {
            var context = new NatsJSContext(connection);
            (await context.PublishAsync(NatsEventBus.Subject, new byte[] { 123 }, cancellationToken: timeout.Token)).EnsureSuccess();
            await using var publisher = new NatsEventBus(Url());
            await publisher.PublishAsync(new KellaEvent
            {
                OrganizationId = evt.OrganizationId, ServerId = evt.ServerId, Ts = evt.Ts,
                Module = evt.Module, Type = evt.Type,
            }, timeout.Token);
        }
        await using var worker = new NatsEventBus(Url());
        await using (var subscription = worker.SubscribeAsync(timeout.Token).GetAsyncEnumerator(timeout.Token))
        {
            Assert.True(await subscription.MoveNextAsync());
            var received = subscription.Current;
            Assert.Equal(evt.Id, received.Event.Id);
            Assert.Equal(evt.OrganizationId, received.Event.OrganizationId);
            Assert.Equal("10", received.Event.Attrs["uptimeSec"]);
            await received.AcknowledgeAsync(timeout.Token);
            Assert.True(await subscription.MoveNextAsync());
            Assert.NotEqual(evt.Id, subscription.Current.Event.Id);
            await subscription.Current.AcknowledgeAsync(timeout.Token);
        }
        await using (var connection = new NatsConnection(new NatsOpts { Url = Url() }))
        {
            var deadLetters = await new NatsJSContext(connection).GetStreamAsync(NatsEventBus.DeadLetterStream, cancellationToken: timeout.Token);
            Assert.Equal(1L, deadLetters.Info.State.Messages);
        }
        // A new process with the same durable consumer sees neither the acknowledged event nor its duplicate.
        await using var replacement = new NatsEventBus(Url());
        using var noEvents = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        await using var empty = replacement.SubscribeAsync(noEvents.Token).GetAsyncEnumerator(noEvents.Token);
        try { Assert.False(await empty.MoveNextAsync()); }
        catch (OperationCanceledException) when (noEvents.IsCancellationRequested) { }
    }
}
