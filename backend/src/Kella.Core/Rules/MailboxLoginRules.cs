using System.Net;
using Kella.Core.Domain;
using Kella.Core.Events;

namespace Kella.Core.Rules;

public sealed class MailBruteForceAccountRule : IRule
{
    public const string RuleCode = "mail.bruteforce_account";
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(30);
    private readonly Dictionary<string, Attempts> _attempts = new(StringComparer.Ordinal);
    private readonly LinkedList<string> _recency = new();
    private readonly object _gate = new();

    public string Code => RuleCode;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.MailAuthFailed };

    public RuleMatch? Evaluate(KellaEvent evt)
    {
        var mailbox = MailboxLoginIdentity.Read(evt);
        if (evt.Type != Events.EventTypes.MailAuthFailed || mailbox is null ||
            !IPAddress.TryParse(evt.SourceIp, out var address)) return null;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();

        var key = MailboxLoginIdentity.Key(evt, mailbox);
        lock (_gate)
        {
            if (!_attempts.TryGetValue(key, out var attempts))
            {
                if (_attempts.Count >= 4096)
                {
                    _attempts.Remove(_recency.First!.Value);
                    _recency.RemoveFirst();
                }
                attempts = new Attempts(evt.Ts, _recency.AddLast(key));
                _attempts.Add(key, attempts);
            }

            if (evt.Ts > attempts.Latest) attempts.Latest = evt.Ts;
            var cutoff = attempts.Latest - Window;
            if (evt.Ts < cutoff) return null;
            var hits = attempts.Hits;
            while (hits.TryPeek(out _, out var oldest) && oldest < cutoff) hits.Dequeue();
            hits.Enqueue(address, evt.Ts);
            if (hits.Count > 4096) hits.Dequeue();
            _recency.Remove(attempts.Node);
            _recency.AddLast(attempts.Node);
            if (hits.Count < 200) return null;
            var distinct = hits.UnorderedItems.Select(hit => hit.Element).Distinct().Count();
            if (distinct < 20) return null;

            var count = hits.Count;
            hits.Clear();
            return new RuleMatch(Code, Severity.Warning, $"Distributed password guessing for {mailbox}",
                $"{count} failed logins from {distinct} IPs in 30 minutes.",
                new Dictionary<string, string>
                {
                    ["mailbox"] = mailbox,
                    ["failures"] = count.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    ["distinctIps"] = distinct.ToString(System.Globalization.CultureInfo.InvariantCulture)
                }, []);
        }
    }

    private sealed class Attempts(DateTimeOffset latest, LinkedListNode<string> node)
    {
        public DateTimeOffset Latest { get; set; } = latest;
        public LinkedListNode<string> Node { get; } = node;
        public PriorityQueue<IPAddress, DateTimeOffset> Hits { get; } = new();
    }
}

public sealed class MailNewCountryLoginRule : IRule
{
    public const string RuleCode = "mail.new_country_login";
    public string Code => RuleCode;
    public IReadOnlySet<string> EventTypes { get; } = new HashSet<string> { Events.EventTypes.MailAuthSucceeded };

    public RuleMatch? Evaluate(KellaEvent evt) => null;

    public RuleMatch? Evaluate(string mailbox, string country, IReadOnlyCollection<string> priorCountries)
    {
        if (priorCountries.Count == 0 || priorCountries.Contains(country, StringComparer.Ordinal)) return null;
        return new RuleMatch(Code, Severity.Warning, $"New login country for {mailbox}",
            $"Successful login from {country}, outside the mailbox's known countries in the past 90 days.",
            new Dictionary<string, string> { ["mailbox"] = mailbox, ["country"] = country }, []);
    }
}

public static class MailboxLoginIdentity
{
    public static string? Read(KellaEvent evt)
    {
        var user = evt.Attrs.GetValueOrDefault("user")?.Trim().ToLowerInvariant();
        return string.IsNullOrEmpty(user) || user.Length > 254 || user.Any(char.IsControl) ? null : user;
    }

    public static string Key(KellaEvent evt, string mailbox) =>
        $"{evt.OrganizationId}:{evt.ServerId}:{Scope(evt)}:{mailbox}";

    public static string Scope(KellaEvent evt) => $"{evt.WorkspaceId:N}:{evt.TenantId:N}";
}
