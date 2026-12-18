using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

/// <summary>
/// Read-only MCP (Model Context Protocol) endpoint so owners can ask their own
/// AI assistant about their servers. JSON-RPC 2.0 over HTTP POST /mcp with a
/// per-organization bearer token (created by an admin, shown once, stored as
/// SHA-256 hash in organization settings). Tools are read-only by design:
/// list_servers, list_monitors, list_incidents. No action can be taken
/// through MCP, and results are scoped to the token's organization.
/// </summary>
public static class McpEndpoints
{
    private const string TokenHashKey = "mcpTokenHash";

    public static void MapMcpEndpoints(this WebApplication app)
    {
        var settings = app.MapGroup("/api/settings/mcp").RequireAuthorization()
            .AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();
        settings.MapGet("", async (OrgContext org, KellaDbContext db, CancellationToken ct) =>
        {
            var organization = await db.Organizations.AsNoTracking()
                .SingleOrDefaultAsync(o => o.Id == org.OrganizationId, ct);
            return organization is null ? Results.NotFound()
                : Results.Ok(new { hasToken = organization.Settings.ContainsKey(TokenHashKey) });
        });
        settings.MapPost("/token", async (HttpContext http, OrgContext org, KellaDbContext db, CancellationToken ct) =>
        {
            var organization = await db.Organizations.SingleOrDefaultAsync(o => o.Id == org.OrganizationId, ct);
            if (organization is null) return Results.NotFound();
            var secret = Tokens.Create("");
            var token = $"kella_mcp_{organization.Id:N}.{secret}";
            organization.Settings[TokenHashKey] = Tokens.Hash(token);
            TenantEndpoints.Audit(db, organization.Id, http, "mcp.token_created", $"organization:{organization.Id}");
            await db.SaveChangesAsync(ct);
            // Shown once; only the hash is stored.
            return Results.Ok(new { token });
        });
        settings.MapDelete("/token", async (HttpContext http, OrgContext org, KellaDbContext db, CancellationToken ct) =>
        {
            var organization = await db.Organizations.SingleOrDefaultAsync(o => o.Id == org.OrganizationId, ct);
            if (organization is null) return Results.NotFound();
            organization.Settings.Remove(TokenHashKey);
            TenantEndpoints.Audit(db, organization.Id, http, "mcp.token_revoked", $"organization:{organization.Id}");
            await db.SaveChangesAsync(ct);
            return Results.NoContent();
        });

        app.MapPost("/mcp", HandleAsync).AllowAnonymous().RequireRateLimiting("analysis");
    }

    private static async Task<IResult> HandleAsync(HttpContext http, OrgContext org, KellaDbContext db, CancellationToken ct)
    {
        var organization = await AuthenticateAsync(http, db, ct);
        if (organization is null) return Results.Unauthorized();
        org.Set(organization.Id);

        JsonDocument document;
        try { document = await JsonDocument.ParseAsync(http.Request.Body, cancellationToken: ct); }
        catch (JsonException) { return RpcError(null, -32700, "Parse error"); }
        using (document)
        {
            var root = document.RootElement;
            var id = root.TryGetProperty("id", out var idValue) ? idValue.Clone() : (JsonElement?)null;
            var method = root.TryGetProperty("method", out var m) ? m.GetString() : null;
            switch (method)
            {
                case "initialize":
                    return RpcResult(id, new
                    {
                        protocolVersion = "2025-03-26",
                        capabilities = new { tools = new { } },
                        serverInfo = new { name = "kella", version = "1.0.0" },
                    });
                case "ping":
                    return RpcResult(id, new { });
                case "tools/list":
                    return RpcResult(id, new { tools = Tools });
                case "tools/call":
                    var name = root.TryGetProperty("params", out var p) && p.TryGetProperty("name", out var n)
                        ? n.GetString() : null;
                    var text = name switch
                    {
                        "list_servers" => await ListServersAsync(db, ct),
                        "list_monitors" => await ListMonitorsAsync(db, ct),
                        "list_incidents" => await ListIncidentsAsync(db, ct),
                        _ => null,
                    };
                    return text is null
                        ? RpcError(id, -32602, $"Unknown tool: {name}")
                        : RpcResult(id, new { content = new[] { new { type = "text", text } }, isError = false });
                default:
                    return RpcError(id, -32601, $"Method not found: {method}");
            }
        }
    }

    private static async Task<Kella.Core.Domain.Organization?> AuthenticateAsync(
        HttpContext http, KellaDbContext db, CancellationToken ct)
    {
        var header = http.Request.Headers.Authorization.ToString();
        if (!header.StartsWith("Bearer kella_mcp_", StringComparison.Ordinal)) return null;
        var token = header["Bearer ".Length..].Trim();
        var dot = token.IndexOf('.');
        if (dot < 0 || !Guid.TryParseExact(token["kella_mcp_".Length..dot], "N", out var orgId)) return null;
        var organization = await db.Organizations.AsNoTracking()
            .SingleOrDefaultAsync(o => o.Id == orgId && o.DisabledAt == null, ct);
        if (organization is null || !organization.Settings.TryGetValue(TokenHashKey, out var stored)) return null;
        var presented = Encoding.UTF8.GetBytes(Tokens.Hash(token));
        var expected = Encoding.UTF8.GetBytes(stored);
        return presented.Length == expected.Length &&
               CryptographicOperations.FixedTimeEquals(presented, expected) ? organization : null;
    }

    private static readonly object[] Tools =
    [
        new { name = "list_servers", description = "List this organization's servers with status and OS. Read-only.",
            inputSchema = new { type = "object", properties = new { } } },
        new { name = "list_monitors", description = "List uptime/heartbeat monitors with current status. Read-only.",
            inputSchema = new { type = "object", properties = new { } } },
        new { name = "list_incidents", description = "List the 50 most recent incidents with severity and status. Read-only.",
            inputSchema = new { type = "object", properties = new { } } },
    ];

    private static async Task<string> ListServersAsync(KellaDbContext db, CancellationToken ct) =>
        JsonSerializer.Serialize(await db.Servers.AsNoTracking().OrderBy(s => s.Name).Take(200)
            .Select(s => new { s.Name, s.Hostname, s.PublicIp, s.Os, status = s.Status.ToString() })
            .ToListAsync(ct));

    private static async Task<string> ListMonitorsAsync(KellaDbContext db, CancellationToken ct) =>
        JsonSerializer.Serialize(await db.Monitors.AsNoTracking().OrderBy(m => m.Name).Take(200)
            .Select(m => new { m.Name, kind = m.Kind.ToString(), m.Target, status = m.Status.ToString(),
                m.LastCheckedAt, m.LastLatencyMs, m.SslExpiresAt, m.DomainExpiresAt })
            .ToListAsync(ct));

    private static async Task<string> ListIncidentsAsync(KellaDbContext db, CancellationToken ct) =>
        JsonSerializer.Serialize(await db.Incidents.AsNoTracking().OrderByDescending(i => i.Number).Take(50)
            .Select(i => new { i.Number, i.Type, severity = i.Severity.ToString(),
                status = i.Status.ToString(), i.Title })
            .ToListAsync(ct));

    private static IResult RpcResult(JsonElement? id, object result) =>
        Results.Ok(new { jsonrpc = "2.0", id, result });

    private static IResult RpcError(JsonElement? id, int code, string message) =>
        Results.Ok(new { jsonrpc = "2.0", id, error = new { code, message } });
}
