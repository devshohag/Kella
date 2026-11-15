using System.Globalization;
using System.Text.Json;
using Kella.Core.Actions;
using Kella.Core.Domain;
using Kella.Core.Events;

namespace Kella.Core.Rules;

public sealed class WebTrafficRule(int minimumRpm, double spikeMultiplier) : IRule
{
    public const string RuleCode = "web.spike";
    public string Code => RuleCode;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.WebRequestSummary };

    public RuleMatch? Evaluate(KellaEvent evt) => Evaluate(evt, []);

    public RuleMatch? Evaluate(KellaEvent evt, IReadOnlyList<WebTrafficSample> history, bool campaignConfirmed = false)
    {
        if (evt.AssetId is null || WebTrafficSample.Read(evt) is not { } current ||
            !evt.Attrs.TryGetValue("site", out var site)) return null;
        var ordered = history.OrderBy(sample => sample.Requests).ToArray();
        var baseline = ordered.Length >= 30 ? ordered[(int)Math.Ceiling(ordered.Length * .95) - 1].Requests : (int?)null;
        var threshold = Math.Max(minimumRpm, (baseline ?? 0) * spikeMultiplier);
        var incidentKey = $"{Code}:{evt.AssetId:N}";
        if (current.Requests <= threshold)
        {
            return current.Requests <= threshold * .8
                ? new RuleMatch(Code, Severity.Info, $"Traffic recovered for {site}", "Requests returned below the recovery threshold.",
                    new Dictionary<string, string> { ["site"] = site }, [], IsRecovery: true, IncidentKey: incidentKey)
                : null;
        }
        var classification = Classify(current, ordered, baseline.HasValue, campaignConfirmed);
        var evidence = new Dictionary<string, string>
        {
            ["site"] = site,
            ["rpm"] = current.Requests.ToString(CultureInfo.InvariantCulture),
            ["baselineP95"] = baseline?.ToString(CultureInfo.InvariantCulture) ?? "warming up",
            ["threshold"] = threshold.ToString(CultureInfo.InvariantCulture),
            ["classification"] = classification.Label,
            ["classificationScore"] = classification.Score?.ToString("0.00", CultureInfo.InvariantCulture) ?? "unavailable",
            ["signals"] = classification.Signals,
            ["mailCampaign"] = campaignConfirmed ? "confirmed in same workspace and customer" : "unavailable"
        };
        SuggestedAction[] actions = classification.Label == "likely customer traffic"
            ? new[] { new SuggestedAction(ActionKinds.CapSiteCpu,
                new Dictionary<string, string> { ["site"] = site, ["pct"] = "75" }, ActionMode.Approval,
                $"Limit CPU for {site} to 75% of one CPU") }
            : [];
        return new RuleMatch(Code, Severity.Warning, $"Traffic spike for {site}",
            $"{current.Requests} requests in one minute. Classification: {classification.Label}.", evidence, actions,
            IncidentKey: incidentKey);
    }

    private static (string Label, double? Score, string Signals) Classify(WebTrafficSample current,
        IReadOnlyList<WebTrafficSample> history, bool reliableBaseline, bool campaignConfirmed)
    {
        if (!reliableBaseline) return ("review required", null, "Insufficient same-hour traffic history");
        var samples = history.Where(sample => sample.Requests > 0).ToArray();
        if (samples.Length < 15) return ("review required", null, "Insufficient nonzero traffic history");
        var signals = new Dictionary<string, bool>();
        if (current.LoginRequests is int login && samples.Count(s => s.LoginRequests.HasValue) >= 15)
            signals["login share"] = (double)login / current.Requests <=
                samples.Where(s => s.LoginRequests.HasValue).Average(s => (double)s.LoginRequests!.Value / s.Requests) + .02;
        if (!current.Capped && current.Networks is int networks && samples.Count(s => !s.Capped && s.Networks.HasValue) >= 15)
            signals["network diversity"] = (double)networks / current.Requests >=
                samples.Where(s => !s.Capped && s.Networks.HasValue).Average(s => (double)s.Networks!.Value / s.Requests) * .5;
        var historicalCheckout = samples.Where(s => s.CheckoutRequests.HasValue).ToArray();
        if (current.CheckoutRequests is int checkout && historicalCheckout.Length >= 15 && historicalCheckout.Any(s => s.CheckoutRequests > 0))
            signals["checkout share"] = (double)checkout / current.Requests >=
                historicalCheckout.Average(s => (double)s.CheckoutRequests!.Value / s.Requests) * .9;
        var countryHistory = samples.Where(s => s.Countries is not null).ToArray();
        if (current.Countries is { } currentCountries && countryHistory.Length >= 15)
        {
            var totals = countryHistory.SelectMany(s => s.Countries!).GroupBy(pair => pair.Key)
                .ToDictionary(group => group.Key, group => group.Sum(pair => (long)pair.Value));
            var known = totals.Where(pair => pair.Value >= totals.Values.Sum() * .05).Select(pair => pair.Key).ToHashSet();
            if (known.Count > 0)
            {
                var usual = totals.Where(pair => known.Contains(pair.Key)).Sum(pair => pair.Value) / (double)totals.Values.Sum();
                var observed = currentCountries.Where(pair => known.Contains(pair.Key)).Sum(pair => (long)pair.Value) /
                    (double)currentCountries.Values.Sum();
                signals["usual country share"] = Math.Abs(usual - observed) <= .10;
            }
        }
        var browsers = samples.Where(s => s.BrowserShare.HasValue).ToArray();
        if (current.BrowserShare is double share && browsers.Length >= 15)
            signals["non-browser share"] = share <= browsers.Average(s => s.BrowserShare!.Value) + .02;

        var evidence = string.Join(", ", signals.Select(signal => $"{signal.Key}: {(signal.Value ? "typical" : "changed")}"));
        if (signals.Count < 3) return ("review required", null, evidence);
        if (campaignConfirmed)
        {
            signals["mail campaign"] = true;
            evidence += ", mail campaign: confirmed";
        }
        var score = (double)signals.Values.Count(value => value) / signals.Count;
        return (score >= .7 ? "likely customer traffic" : score <= .3 ? "likely attack" : "review required", score, evidence);
    }
}

public sealed record WebTrafficSample(int Requests, int? LoginRequests, int? CheckoutRequests, int? Networks, bool Capped,
    IReadOnlyDictionary<string, int>? Countries = null, double? BrowserShare = null)
{
    public static WebTrafficSample? Read(KellaEvent evt)
    {
        int? Count(string name) => int.TryParse(evt.Attrs.GetValueOrDefault(name), NumberStyles.None,
            CultureInfo.InvariantCulture, out var count) ? count : null;
        if (Count("rpm") is not int requests || Count("invalidLines") is > 0) return null;
        int? Bounded(string name) => Count(name) is int count && count <= requests ? count : null;
        Dictionary<string, int>? countries = null;
        if (evt.Attrs.GetValueOrDefault("countries") is { } raw)
        {
            try
            {
                var parsed = JsonSerializer.Deserialize<Dictionary<string, int>>(raw);
                var total = parsed?.Values.Sum(value => (long)value);
                if (parsed is { Count: > 0 and <= 676 } && parsed.All(pair => pair.Key.Length == 2 &&
                    pair.Key.All(char.IsAsciiLetterUpper) && pair.Value > 0) && total <= requests && total >= requests * .8)
                    countries = parsed;
            }
            catch (JsonException) { }
        }
        double? browserShare = Bounded("browserObserved") is int observed && observed > 0 && observed >= requests * .8 &&
            Bounded("nonBrowserRequests") is int nonBrowser && nonBrowser <= observed ? (double)nonBrowser / observed : null;
        return new(requests, Bounded("loginRequests"), Bounded("checkoutRequests"), Bounded("uniqueNetworks"),
            evt.Attrs.GetValueOrDefault("cardinalityCapped") != "false", countries, browserShare);
    }
}
