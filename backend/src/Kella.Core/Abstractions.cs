using Kella.Core.Domain;

namespace Kella.Core;

/// <summary>The organization the current request or job runs for. Drives the EF Core query filter.</summary>
public interface IOrgContext
{
    Guid? OrganizationId { get; }
}

/// <summary>Event bus between ingest and workers. Phase 0: in-process channel. Later: NATS JetStream.</summary>
public interface IEventBus
{
    ValueTask PublishAsync(KellaEvent evt, CancellationToken ct);
    IAsyncEnumerable<EventDelivery> SubscribeAsync(CancellationToken ct);
}

public sealed record EventDelivery(KellaEvent Event, Func<CancellationToken, ValueTask> AcknowledgeAsync);

/// <summary>A suggested action produced by a rule; turned into <see cref="KellaAction"/> by the playbook runner.</summary>
public sealed record SuggestedAction(string Kind, IReadOnlyDictionary<string, string> Params, ActionMode Mode, string Label);

/// <summary>Result of a rule match before it is persisted.</summary>
public sealed record RuleMatch(
    string RuleCode,
    Severity Severity,
    string Title,
    string Summary,
    IReadOnlyDictionary<string, string> Evidence,
    IReadOnlyList<SuggestedAction> Actions,
    bool IsRecovery = false,
    string? IncidentKey = null);

/// <summary>Deterministic detection rule. Must never call an LLM or do I/O.</summary>
public interface IRule
{
    string Code { get; }
    /// <summary>Event types this rule wants to see.</summary>
    IReadOnlySet<string> EventTypes { get; }
    RuleMatch? Evaluate(KellaEvent evt);
}

public enum AlertChannelKind { Email, Telegram, WhatsApp, Voice, Slack, Discord, Webhook, Teams, GoogleChat, PagerDuty, Opsgenie }

public sealed record AlertMessage(
    Guid IncidentId,
    int IncidentNumber,
    Severity Severity,
    string Title,
    string Body,
    IReadOnlyList<string> ReplyOptions,
    long? ReplyToMessageId = null,
    Guid? OrganizationId = null,
    Guid? DeliveryId = null);

public interface IAlertChannel
{
    AlertChannelKind Kind { get; }
    Task<long?> SendAsync(User recipient, AlertMessage message, CancellationToken ct);
}

/// <summary>Routes an incident to the organization's channels and records each delivery (SPEC §12).</summary>
public interface IAlertRouter
{
    Task RouteAsync(Incident incident, CancellationToken ct);
}

public sealed record AiAnalysis(string WhatHappened, string Impact, IReadOnlyList<string> RecommendedActions,
    string CustomerNote, string Confidence, IReadOnlyList<string>? EvidenceReferences = null);

public interface IAiProvider
{
    string Name { get; }
    /// <summary>Context must already be redacted (see <see cref="Ai.Redactor"/>).</summary>
    Task<AiAnalysis> AnalyzeIncidentAsync(string redactedContextJson, string language, CancellationToken ct);
    /// <summary>Plain-text completion for report summaries and connection tests.
    /// Input must already be redacted. Never used in the hot path.</summary>
    Task<string> CompleteTextAsync(string system, string user, CancellationToken ct) =>
        throw new NotSupportedException("This AI provider does not support text completion.");
}
