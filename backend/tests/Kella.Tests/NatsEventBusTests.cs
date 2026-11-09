using DotNet.Testcontainers.Builders;
using Kella.Core.Domain;
using Kella.Infrastructure.Pipeline;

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
        await using var worker = new NatsEventBus(Url());
        await using (var subscription = worker.SubscribeAsync(timeout.Token).GetAsyncEnumerator(timeout.Token))
        {
            Assert.True(await subscription.MoveNextAsync());
            var received = subscription.Current;
            Assert.Equal(evt.Id, received.Event.Id);
            Assert.Equal(evt.OrganizationId, received.Event.OrganizationId);
            Assert.Equal("10", received.Event.Attrs["uptimeSec"]);
            await received.AcknowledgeAsync(timeout.Token);
        }
        // A new process with the same durable consumer sees neither the acknowledged event nor its duplicate.
        await using var replacement = new NatsEventBus(Url());
        using var noEvents = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        await using var empty = replacement.SubscribeAsync(noEvents.Token).GetAsyncEnumerator(noEvents.Token);
        try { Assert.False(await empty.MoveNextAsync()); }
        catch (OperationCanceledException) when (noEvents.IsCancellationRequested) { }
    }
}
