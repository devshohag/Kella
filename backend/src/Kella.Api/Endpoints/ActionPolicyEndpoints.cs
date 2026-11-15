using Kella.Infrastructure;
using Kella.Core;
using Kella.Core.Actions;
using Kella.Core.Rules;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Pipeline;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public sealed record ActionPauseInput(bool? Paused);
public sealed record RulePolicyInput(string? Mode);
public sealed record PlaybookInput(string[]? Actions);
public sealed record IpAllowlistInput(string[]? Entries);

public static class ActionPolicyEndpoints
{
    private static string[] AvailableActions(string code) => code switch
    {
        "ssh.bruteforce" or "mail.bruteforce_ip" or "voice.sip_bruteforce" or WindowsRdpRule.RuleCode => [ActionKinds.BlockIp],
        "mail.outbound_spike" or "mail.account_takeover" => [ActionKinds.HoldSender],
        "web.spike" => [ActionKinds.CapSiteCpu],
        _ => [],
    };

    public static void MapActionPolicyEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/api/settings/actions").RequireAuthorization()
            .AddEndpointFilter<RequireOrgFilter>().AddEndpointFilter<AdminFilter>();

        group.MapGet("", async (OrgContext org, KellaDbContext db, CancellationToken ct) =>
            Results.Ok(new { paused = await ActionPause.IsPausedAsync(db, org.OrganizationId!.Value, ct) }));

        group.MapGet("/ip-allowlist", async (OrgContext org, KellaDbContext db, CancellationToken ct) =>
        {
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == org.OrganizationId, ct);
            return Results.Ok(new { entries = OrganizationIpAllowlist.Read(organization.Settings) });
        });

        group.MapPut("/ip-allowlist", async (IpAllowlistInput input, OrgContext org, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            if (input.Entries is null || input.Entries.Length > OrganizationIpAllowlist.MaxEntries)
                return Results.Problem("Provide up to 256 IP addresses or CIDR networks.", statusCode: 400);
            var entries = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var entry in input.Entries)
            {
                if (!OrganizationIpAllowlist.TryParse(entry?.Trim(), out var network))
                    return Results.Problem("Invalid IP address or CIDR network.", statusCode: 400);
                entries.Add(network.ToString());
            }
            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            if (OrganizationIpAllowlist.Read(organization.Settings).SequenceEqual(entries)) return Results.NoContent();
            organization.Settings[OrganizationIpAllowlist.Setting] = string.Join(',', entries);
            TenantEndpoints.Audit(db, organization.Id, http, "actions.ip_allowlist_updated", $"organization:{organization.Id}",
                System.Text.Json.JsonSerializer.Serialize(new { entries }));
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            return Results.NoContent();
        });

        group.MapPut("", async (ActionPauseInput input, OrgContext org, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            if (input.Paused is not bool paused) return Results.BadRequest();
            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            if (ActionPause.IsPaused(organization) == paused) return Results.NoContent();
            organization.Settings[ActionPause.Setting] = paused ? "true" : "false";
            TenantEndpoints.Audit(db, organization.Id, http, paused ? "actions.paused" : "actions.resumed",
                $"organization:{organization.Id}");
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            return Results.NoContent();
        });

        group.MapGet("/rules", async (Guid? workspaceId, Guid? tenantId, IEnumerable<IRule> rules, OrgContext org, KellaDbContext db, CancellationToken ct) =>
        {
            if (await ValidateScopeAsync(db, workspaceId, tenantId, ct) is { } error) return error;
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == org.OrganizationId, ct);
            return Results.Ok(rules.OrderBy(r => r.Code).Select(r => new
            {
                r.Code,
                Mode = organization.Settings.GetValueOrDefault(RulePolicy.Key(r.Code, workspaceId, tenantId)),
                EffectiveMode = RulePolicy.Resolve(organization.Settings, r.Code, workspaceId, tenantId),
                AvailableActions = AvailableActions(r.Code),
                PlaybookActions = organization.Settings.TryGetValue(RulePolicy.PlaybookKey(r.Code, workspaceId, tenantId), out var actions)
                    ? actions.Split(',', StringSplitOptions.RemoveEmptyEntries) : null,
            }));
        });

        group.MapGet("/rules/ssh.bruteforce/parameters", async (OrgContext org, KellaDbContext db, CancellationToken ct) =>
        {
            var organization = await db.Organizations.AsNoTracking().SingleAsync(o => o.Id == org.OrganizationId, ct);
            return Results.Ok(RulePolicy.SshParameters(organization.Settings));
        });

        group.MapPut("/rules/ssh.bruteforce/parameters", async (SshRuleParameters input,
            OrgContext org, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            if (!input.IsValid())
                return Results.Problem("Use 1–4096 failures, a 1–120 minute window, and a block duration of 1–86400 seconds.", statusCode: 400);
            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            if (RulePolicy.SshParameters(organization.Settings) == input) return Results.NoContent();
            var value = System.Text.Json.JsonSerializer.Serialize(input);
            if (input == SshRuleParameters.Default) organization.Settings.Remove(RulePolicy.SshParametersKey);
            else organization.Settings[RulePolicy.SshParametersKey] = value;
            TenantEndpoints.Audit(db, organization.Id, http, "rule.parameters_updated", RulePolicy.SshParametersKey, value);
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            return Results.NoContent();
        });

        group.MapPut("/rules/{code}/playbook", async (string code, Guid? workspaceId, Guid? tenantId, PlaybookInput input,
            IEnumerable<IRule> rules, OrgContext org, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            if (await ValidateScopeAsync(db, workspaceId, tenantId, ct) is { } error) return error;
            if (!rules.Any(r => r.Code == code)) return Results.NotFound();
            var available = AvailableActions(code);
            if (input.Actions is { } requested && (requested.Length > available.Length ||
                requested.Any(action => !available.Contains(action, StringComparer.Ordinal))))
                return Results.BadRequest();

            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            var key = RulePolicy.PlaybookKey(code, workspaceId, tenantId);
            var value = input.Actions is null ? null : string.Join(',', input.Actions.Order(StringComparer.Ordinal));
            if (organization.Settings.GetValueOrDefault(key) == value) return Results.NoContent();
            if (value is null) organization.Settings.Remove(key);
            else organization.Settings[key] = value;
            TenantEndpoints.Audit(db, organization.Id, http, "rule.playbook_updated", key,
                System.Text.Json.JsonSerializer.Serialize(input));
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            return Results.NoContent();
        });

        group.MapPut("/rules/{code}", async (string code, Guid? workspaceId, Guid? tenantId, RulePolicyInput input, IEnumerable<IRule> rules,
            OrgContext org, KellaDbContext db, HttpContext http, CancellationToken ct) =>
        {
            if (await ValidateScopeAsync(db, workspaceId, tenantId, ct) is { } error) return error;
            if (!rules.Any(r => r.Code == code)) return Results.NotFound();
            if (input.Mode is not ("inherit" or RulePolicy.AlertOnly or RulePolicy.ApprovalRequired or RulePolicy.Enforce or RulePolicy.Disabled))
                return Results.BadRequest();

            var organization = await db.Organizations.SingleAsync(o => o.Id == org.OrganizationId, ct);
            var key = RulePolicy.Key(code, workspaceId, tenantId);
            var mode = input.Mode == "inherit" ? null : input.Mode;
            if (organization.Settings.GetValueOrDefault(key) == mode) return Results.NoContent();
            if (mode is null) organization.Settings.Remove(key);
            else organization.Settings[key] = mode;
            TenantEndpoints.Audit(db, organization.Id, http, "rule.policy_updated", key,
                System.Text.Json.JsonSerializer.Serialize(new { input.Mode, workspaceId, tenantId }));
            try { await db.SaveChangesAsync(ct); }
            catch (DbUpdateConcurrencyException) { return Results.Conflict(); }
            return Results.NoContent();
        });
    }

    private static async Task<IResult?> ValidateScopeAsync(KellaDbContext db, Guid? workspaceId, Guid? tenantId, CancellationToken ct)
    {
        if (workspaceId.HasValue && tenantId.HasValue)
            return Results.Problem("Choose one scope to configure.", statusCode: 400);
        if ((workspaceId.HasValue && !await db.Workspaces.AnyAsync(w => w.Id == workspaceId, ct)) ||
            (tenantId.HasValue && !await db.Tenants.AnyAsync(t => t.Id == tenantId, ct)))
            return Results.NotFound();
        return null;
    }
}
