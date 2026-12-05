using Kella.Core.Domain;

namespace Kella.Core.Events;

public sealed record MailFilterObservation(KellaEvent Event, bool Ambiguous);

public static class MailFilterObservations
{
    public static (Guid Server, string? Adapter, string? Message, string? Recipient) MessageKey(KellaEvent e) =>
        (e.ServerId, e.Attrs.GetValueOrDefault("adapter"), e.Attrs.GetValueOrDefault("messageId"), e.Attrs.GetValueOrDefault("recipient"));

    // Provider revisions are opaque. UUID order cannot resolve conflicting facts at one instant.
    public static MailFilterObservation Newest(IEnumerable<KellaEvent> observations)
    {
        var ordered = observations.OrderByDescending(e => e.Ts).ThenByDescending(e => e.Id).ToList();
        var first = ordered.First();
        var ambiguous = ordered.TakeWhile(e => e.Ts == first.Ts).Any(e =>
            e.Attrs.Count != first.Attrs.Count || e.Attrs.Any(p => !first.Attrs.TryGetValue(p.Key, out var value) || value != p.Value));
        return new(first, ambiguous);
    }
}
