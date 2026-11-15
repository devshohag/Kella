using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Core.Events;
using Kella.Core.Rules;
using Kella.Infrastructure.Pipeline;
using System.Net;
using System.Text;
using System.Text.Json;

namespace Kella.Tests;

public sealed class WebTrafficRuleTests
{
    [Fact]
    public void Site_spikes_record_evidence_and_recover()
    {
        var rule = new WebTrafficRule(300, 5);
        var baseline = Enumerable.Repeat(new WebTrafficSample(50, 5, 10, 20, false), 60).ToArray();
        var benign = Sample("350", "20", "70", "150");
        var likelyAttack = Sample("350", "310", "0", "4");
        Assert.Equal("review required", rule.Evaluate(benign)!.Evidence["classification"]);
        Assert.Equal("likely customer traffic", rule.Evaluate(benign, baseline)!.Evidence["classification"]);
        Assert.Equal("likely attack", rule.Evaluate(likelyAttack, baseline)!.Evidence["classification"]);
        var withCampaign = rule.Evaluate(likelyAttack, baseline, campaignConfirmed: true)!;
        Assert.Equal("0.25", withCampaign.Evidence["classificationScore"]);
        Assert.Contains("mail campaign: confirmed", withCampaign.Evidence["signals"]);
        Assert.True(rule.Evaluate(Sample("10", "1", "0", "5"), baseline)!.IsRecovery);
        likelyAttack.AssetId = null;
        Assert.Null(rule.Evaluate(likelyAttack, baseline));
    }

    [Fact]
    public void Site_mapping_requires_one_exact_match_on_reporting_server()
    {
        var evt = Sample("350", "5", "70", "200");
        evt.AssetId = null;
        var customer = Guid.NewGuid();
        var site = new Asset { OrganizationId = evt.OrganizationId, ServerId = evt.ServerId,
            TenantId = customer, Kind = AssetKind.Site, Identifier = "shop.example.test" };
        var other = new Asset { OrganizationId = evt.OrganizationId, ServerId = Guid.NewGuid(),
            TenantId = Guid.NewGuid(), Kind = AssetKind.Site, Identifier = site.Identifier };
        EventAttribution.Apply(evt, [site, other]);
        Assert.Equal(site.Id, evt.AssetId);
        Assert.Equal(customer, evt.TenantId);
    }

    [Fact]
    public void Scanner_failure_does_not_create_a_malware_finding()
    {
        var evt = Sample("0", "0", "0", "0");
        evt.Type = EventTypes.WebMalwareScan;
        evt.Attrs["scanner"] = "clamav";
        evt.Attrs["status"] = "scanner-error";
        var rule = new WebMalwareRule();
        Assert.Null(rule.Evaluate(evt));
        evt.Attrs["status"] = "detected";
        Assert.Equal(Severity.Critical, rule.Evaluate(evt)!.Severity);
    }

    private static KellaEvent Sample(string requests, string login, string checkout, string networks) => new()
    {
        OrganizationId = Guid.NewGuid(), ServerId = Guid.NewGuid(), AssetId = Guid.NewGuid(),
        Ts = DateTimeOffset.UtcNow, Type = EventTypes.WebRequestSummary, Module = "web",
        Attrs = new() { ["site"] = "shop.example.test", ["rpm"] = requests, ["loginRequests"] = login,
            ["checkoutRequests"] = checkout, ["uniqueNetworks"] = networks, ["cardinalityCapped"] = "false" }
    };

    [Fact]
    public async Task Cloudflare_verifies_exact_hostname_and_preserves_rule_definition()
    {
        var asset = new Asset { OrganizationId = Guid.NewGuid(), Kind = AssetKind.Site, Identifier = "shop.example.test" };
        using var handler = new FixtureWafHandler(new string('c', 32));
        using var client = new HttpClient(handler);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var waf = new CloudflareSiteWaf(client);
        var target = new CloudflareSiteWaf.Target(asset.OrganizationId, asset.Id, asset.Identifier,
            new string('a', 32), new string('b', 32), new string('c', 32), "fixture-token", "http_request_firewall_custom");
        await waf.SetAsync(target, asset, true, timeout.Token);
        await waf.SetAsync(target, asset, true, timeout.Token);
        Assert.Equal(1, handler.Writes);
        await waf.SetAsync(target, asset, false, timeout.Token);
        Assert.False(handler.Enabled);
        handler.Expression = "true";
        await Assert.ThrowsAsync<InvalidOperationException>(() => waf.SetAsync(target, asset, true, timeout.Token));
        Assert.Equal(2, handler.Writes);
    }

    private sealed class FixtureWafHandler(string ruleId) : HttpMessageHandler
    {
        public string Expression { get; set; } = "http.host eq \"shop.example.test\"";
        public bool Enabled { get; private set; }
        public int Writes { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal("api.cloudflare.com", request.RequestUri!.Host);
            Assert.Equal("fixture-token", request.Headers.Authorization!.Parameter);
            if (request.Method == HttpMethod.Patch)
            {
                Assert.EndsWith($"/rules/{ruleId}", request.RequestUri.AbsolutePath);
                using var payload = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
                Assert.Equal(Expression, payload.RootElement.GetProperty("expression").GetString());
                Assert.Equal("managed_challenge", payload.RootElement.GetProperty("action").GetString());
                Enabled = payload.RootElement.GetProperty("enabled").GetBoolean();
                Writes++;
            }
            var rule = new { id = ruleId, expression = Expression, action = "managed_challenge", enabled = Enabled };
            var output = new { success = true, result = new { kind = "zone", phase = "http_request_firewall_custom", rules = new[] { rule } } };
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(JsonSerializer.Serialize(output), Encoding.UTF8, "application/json")
            };
        }
    }
}
