using System.Net;
using System.Text;
using System.Text.Json;
using Kella.Core;
using Kella.Core.Domain;
using Kella.Infrastructure.Alerting;
using Microsoft.Extensions.Configuration;

namespace Kella.Tests;

public class MeghlyVoiceTests
{
    private static NotificationOptions Options(Guid organization, string url = "https://voice.example.test") =>
        new(new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Kella:Voice:Meghly:BaseUrl"] = url,
            ["Kella:Voice:Meghly:OrganizationId"] = organization.ToString(),
            ["Kella:Voice:Meghly:AgentId"] = "11111111-1111-1111-1111-111111111111",
            ["Kella:Voice:Meghly:ApiKey"] = "mvk_fixture_only_not_a_real_secret",
        }).Build());

    [Fact]
    public async Task Critical_call_uses_actual_provider_contract_stable_identity_and_no_raw_evidence()
    {
        var organization = Guid.NewGuid();
        var delivery = Guid.NewGuid();
        var call = Guid.NewGuid();
        var bodies = new List<string>();
        using var http = new NotificationHttpClient(new HttpClient(new Handler(async request =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal("https://voice.example.test/v1/calls", request.RequestUri!.AbsoluteUri);
            Assert.Equal("Bearer", request.Headers.Authorization!.Scheme);
            Assert.Equal("mvk_fixture_only_not_a_real_secret", request.Headers.Authorization.Parameter);
            bodies.Add(await request.Content!.ReadAsStringAsync());
            return Reply(HttpStatusCode.Created, new { id = call, state = "Queued" });
        })));
        var transport = new MeghlyVoiceNotification(Options(organization), http);
        var user = new User { OrganizationId = organization, Phone = "+8801700000000", Name = "Fixture", Email = "private@example.test" };
        var message = new AlertMessage(Guid.NewGuid(), 42, Severity.Critical, "private title", "secret evidence", [],
            OrganizationId: organization, DeliveryId: delivery);
        Assert.Equal(call.ToString(), await transport.DeliverAsync(user, message, default));
        Assert.Equal(call.ToString(), await transport.DeliverAsync(user, message, default));
        using var first = JsonDocument.Parse(bodies[0]);
        using var second = JsonDocument.Parse(bodies[1]);
        Assert.Equal(first.RootElement.GetProperty("idempotencyKey").GetString(), second.RootElement.GetProperty("idempotencyKey").GetString());
        Assert.True(first.RootElement.GetProperty("idempotencyKey").GetString()!.Length <= 100);
        Assert.Equal(user.Phone, first.RootElement.GetProperty("to").GetString());
        Assert.Equal("11111111-1111-1111-1111-111111111111", first.RootElement.GetProperty("agentId").GetString());
        Assert.Equal("Critical", first.RootElement.GetProperty("variables").GetProperty("severity").GetString());
        Assert.DoesNotContain("private", bodies[0]);
        Assert.DoesNotContain("secret evidence", bodies[0]);
    }

    [Fact]
    public async Task Voice_refuses_cross_organization_and_noncritical_incident_calls()
    {
        var organization = Guid.NewGuid();
        var sent = 0;
        using var http = new NotificationHttpClient(new HttpClient(new Handler(_ =>
        {
            sent++;
            return Task.FromResult(Reply(HttpStatusCode.Created, new { id = Guid.NewGuid(), state = "Queued" }));
        })));
        var transport = new MeghlyVoiceNotification(Options(organization), http);
        var user = new User { OrganizationId = organization, Phone = "+8801700000000", Name = "Fixture", Email = "fixture@example.test" };
        var message = new AlertMessage(Guid.NewGuid(), 42, Severity.Critical, "", "", [], OrganizationId: organization, DeliveryId: Guid.NewGuid());
        await Assert.ThrowsAsync<InvalidOperationException>(() => transport.DeliverAsync(user, message with { OrganizationId = Guid.NewGuid() }, default));
        await Assert.ThrowsAsync<InvalidOperationException>(() => transport.DeliverAsync(user, message with { Severity = Severity.Warning }, default));
        user.OrganizationId = Guid.NewGuid();
        await Assert.ThrowsAsync<InvalidOperationException>(() => transport.DeliverAsync(user, message, default));
        Assert.Equal(0, sent);
        Assert.False(new MeghlyVoiceNotification(Options(organization, "http://voice.example.test"), http).Configured);
        Assert.False(new MeghlyVoiceNotification(Options(organization, "https://user:pass@voice.example.test"), http).Configured);
    }

    [Fact]
    public async Task Invalid_acknowledgement_is_uncertain_and_explicit_provider_refusal_is_not_success()
    {
        var organization = Guid.NewGuid();
        using var http = new NotificationHttpClient(new HttpClient(new Handler(_ =>
            Task.FromResult(Reply(HttpStatusCode.Created, new { unexpected = "invalid acknowledgement" })))));
        var user = new User { OrganizationId = organization, Phone = "+8801700000000", Name = "Fixture", Email = "fixture@example.test" };
        var message = new AlertMessage(Guid.NewGuid(), 42, Severity.Critical, "", "", [], OrganizationId: organization, DeliveryId: Guid.NewGuid());
        var error = await Assert.ThrowsAsync<HttpRequestException>(() => new MeghlyVoiceNotification(Options(organization), http).DeliverAsync(user, message, default));
        Assert.Null(error.StatusCode);
        using var oversized = new NotificationHttpClient(new HttpClient(new Handler(_ =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.Created) { Content = new StringContent(new string('x', 65537)) }))));
        var oversizedError = await Assert.ThrowsAsync<HttpRequestException>(() => new MeghlyVoiceNotification(Options(organization), oversized).DeliverAsync(user, message, default));
        Assert.Null(oversizedError.StatusCode);
        using var refused = new NotificationHttpClient(new HttpClient(new Handler(_ =>
            Task.FromResult(Reply(HttpStatusCode.Conflict, new { error = "retry_limit" })))));
        var conflict = await Assert.ThrowsAsync<HttpRequestException>(() => new MeghlyVoiceNotification(Options(organization), refused).DeliverAsync(user, message, default));
        Assert.Equal(HttpStatusCode.Conflict, conflict.StatusCode);
    }

    private static HttpResponseMessage Reply(HttpStatusCode code, object value) => new(code)
        { Content = new StringContent(JsonSerializer.Serialize(value), Encoding.UTF8, "application/json") };
    private sealed class Handler(Func<HttpRequestMessage, Task<HttpResponseMessage>> send) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => send(request);
    }
}
