namespace Kella.Infrastructure.Graph;

/// <summary>Per-organization graph limits (docs/GRAPH-ROADMAP.md G1.4, G1.6, G1.7).</summary>
public sealed record GraphOptions(
    int MaxNodes = 100_000,
    int MaxEdges = 500_000,
    int MaxAttackers = 10_000,
    int AttackerTtlDays = 30,
    int LoginTtlDays = 90,
    bool EnabledByDefault = false)
{
    public const string EnabledSetting = "graph.enabled";

    /// <summary>
    /// With <see cref="EnabledByDefault"/>, maintenance turns the Risk Map on for organizations that have
    /// never set the flag. An explicit "false" is left alone.
    /// </summary>
    public static bool NeverSet(IReadOnlyDictionary<string, string> settings) => !settings.ContainsKey(EnabledSetting);

    public static bool Enabled(IReadOnlyDictionary<string, string> settings) =>
        settings.GetValueOrDefault(EnabledSetting) == "true";
}
