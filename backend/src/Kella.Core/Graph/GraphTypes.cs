namespace Kella.Core.Graph;

/// <summary>
/// Stable node and edge catalog for the Risk Map graph (docs/GRAPH-ROADMAP.md G1.2).
/// Unknown types are rejected at write time; renaming a type requires a data migration.
/// </summary>
public static class GraphTypes
{
    public static class Nodes
    {
        public const string Tenant = "Tenant";
        public const string Workspace = "Workspace";
        public const string Server = "Server";
        public const string IpAddress = "IpAddress";
        public const string Port = "Port";
        public const string Service = "Service";
        public const string Domain = "Domain";
        public const string Mailbox = "Mailbox";
        public const string Site = "Site";
        public const string SipTrunk = "SipTrunk";
        public const string AttackerIp = "AttackerIp";
    }

    public static class Edges
    {
        public const string HostedOn = "hosted_on";
        public const string ExposedOn = "exposed_on";
        public const string Runs = "runs";
        public const string OwnedBy = "owned_by";
        public const string SendsViaIp = "sends_via_ip";
        public const string ResolvesTo = "resolves_to";
        public const string AttackedBy = "attacked_by";
        public const string LoggedInFrom = "logged_in_from";
    }

    /// <summary>Properties every node of the type must carry.</summary>
    public static readonly IReadOnlyDictionary<string, string[]> NodeProperties = new Dictionary<string, string[]>
    {
        [Nodes.Tenant] = ["name"],
        [Nodes.Workspace] = ["name"],
        [Nodes.Server] = ["name"],
        [Nodes.IpAddress] = [],
        [Nodes.Port] = ["protocol", "port"],
        [Nodes.Service] = ["name"],
        [Nodes.Domain] = [],
        [Nodes.Mailbox] = [],
        [Nodes.Site] = [],
        [Nodes.SipTrunk] = [],
        [Nodes.AttackerIp] = [],
    };

    /// <summary>Allowed (from, to) node types for each edge type.</summary>
    public static readonly IReadOnlyDictionary<string, (string From, string To)[]> EdgeEndpoints =
        new Dictionary<string, (string, string)[]>
        {
            [Edges.HostedOn] = [(Nodes.Mailbox, Nodes.Server), (Nodes.Domain, Nodes.Server), (Nodes.Site, Nodes.Server),
                (Nodes.SipTrunk, Nodes.Server)],
            [Edges.ExposedOn] = [(Nodes.Server, Nodes.IpAddress), (Nodes.Service, Nodes.Port), (Nodes.Port, Nodes.IpAddress)],
            [Edges.Runs] = [(Nodes.Server, Nodes.Service)],
            [Edges.OwnedBy] = [(Nodes.Mailbox, Nodes.Tenant), (Nodes.Domain, Nodes.Tenant), (Nodes.Site, Nodes.Tenant),
                (Nodes.SipTrunk, Nodes.Tenant), (Nodes.Mailbox, Nodes.Workspace), (Nodes.Domain, Nodes.Workspace),
                (Nodes.Site, Nodes.Workspace), (Nodes.SipTrunk, Nodes.Workspace)],
            [Edges.SendsViaIp] = [(Nodes.Server, Nodes.IpAddress), (Nodes.Mailbox, Nodes.IpAddress)],
            [Edges.ResolvesTo] = [(Nodes.Domain, Nodes.IpAddress), (Nodes.Site, Nodes.IpAddress)],
            [Edges.AttackedBy] = [(Nodes.Server, Nodes.AttackerIp), (Nodes.Mailbox, Nodes.AttackerIp), (Nodes.SipTrunk, Nodes.AttackerIp)],
            [Edges.LoggedInFrom] = [(Nodes.Mailbox, Nodes.IpAddress)],
        };

    public static bool IsNodeType(string type) => NodeProperties.ContainsKey(type);

    public static bool IsEdgeType(string type) => EdgeEndpoints.ContainsKey(type);

    /// <summary>Throws when the node type is unknown or a required property is missing.</summary>
    public static void ValidateNode(string type, string key, IReadOnlyDictionary<string, string> properties)
    {
        if (!NodeProperties.TryGetValue(type, out var required))
            throw new ArgumentException($"Unknown graph node type '{type}'.", nameof(type));
        if (string.IsNullOrWhiteSpace(key) || key.Length > 512)
            throw new ArgumentException("Graph node keys must be 1-512 characters.", nameof(key));
        if (required.FirstOrDefault(name => string.IsNullOrWhiteSpace(properties.GetValueOrDefault(name))) is { } missing)
            throw new ArgumentException($"Graph node type '{type}' requires property '{missing}'.", nameof(properties));
    }

    /// <summary>Throws when the edge type is unknown or does not connect these node types.</summary>
    public static void ValidateEdge(string type, string fromType, string toType)
    {
        if (!EdgeEndpoints.TryGetValue(type, out var endpoints))
            throw new ArgumentException($"Unknown graph edge type '{type}'.", nameof(type));
        if (!endpoints.Contains((fromType, toType)))
            throw new ArgumentException($"Graph edge '{type}' cannot connect {fromType} to {toType}.", nameof(type));
    }
}
