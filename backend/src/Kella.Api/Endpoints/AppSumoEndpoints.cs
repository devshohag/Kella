using System.Text;
using System.Text.Json;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Kella.Infrastructure.Alerting;
using Kella.Infrastructure.Licensing;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace Kella.Api.Endpoints;

public sealed record SignupRequest(string Name, string Email, string Password, string OrganizationName, Guid? LicenseKey);

/// <summary>AppSumo licensing webhook (L6), OAuth callback and card-free signup (L7).</summary>
public static class AppSumoEndpoints
{
    public static void MapAppSumoEndpoints(this WebApplication app)
    {
        app.MapPost("/api/appsumo/webhook", async (HttpContext http, AppSumoOptions options,
            AppSumoLicenseService licenses, CancellationToken ct) =>
        {
            if (!options.WebhookConfigured)
                return Results.Problem("AppSumo licensing is not configured.", statusCode: 503);
            using var buffer = new MemoryStream();
            await http.Request.Body.CopyToAsync(buffer, ct);
            var body = buffer.ToArray();
            if (body.Length > 65536) return Results.StatusCode(413);
            var now = DateTimeOffset.UtcNow;
            if (!AppSumoSignature.Verify(options.ApiKey,
                    http.Request.Headers["X-Appsumo-Timestamp"].ToString(),
                    http.Request.Headers["X-Appsumo-Signature"].ToString(), body, now))
                return Results.Unauthorized();

            var payload = Encoding.UTF8.GetString(body);
            string? eventName = null;
            var isTest = false;
            try
            {
                using var doc = JsonDocument.Parse(payload);
                if (doc.RootElement.ValueKind == JsonValueKind.Object)
                {
                    if (doc.RootElement.TryGetProperty("event", out var e)) eventName = e.GetString();
                    if (doc.RootElement.TryGetProperty("test", out var t) && t.ValueKind == JsonValueKind.True) isTest = true;
                }
            }
            catch (JsonException) { return Results.BadRequest(); }
            if (isTest) return Results.Ok(new { @event = eventName, success = true });

            var result = await licenses.ProcessAsync(payload, now, ct);
            return result.Ok
                ? Results.Ok(new { @event = result.Event, success = true })
                : Results.Problem(result.Error ?? "invalid_payload", statusCode: 400);
        }).AllowAnonymous().RequireRateLimiting("webhook");

        // Buyer clicks Activate on AppSumo and lands here with a code (§5.2).
        app.MapGet("/appsumo/callback", async (HttpContext http, AppSumoOptions options,
            IAppSumoOAuthClient oauth, KellaDbContext db, CancellationToken ct) =>
        {
            if (!options.OAuthConfigured)
                return Results.Problem("AppSumo licensing is not configured.", statusCode: 503);
            var code = http.Request.Query["code"].ToString();
            var licenseKey = await oauth.LicenseKeyForCodeAsync(code, ct);
            if (licenseKey is not Guid key) return Results.Redirect("/login?appsumo=failed");
            var license = await db.AppSumoLicenses.AsNoTracking().SingleOrDefaultAsync(l => l.LicenseKey == key, ct);
            if (license is null)
            {
                // OAuth arrived before the webhook: keep the key so signup can attach it.
                db.AppSumoLicenses.Add(new AppSumoLicense { LicenseKey = key, Status = "inactive" });
                await db.SaveChangesAsync(ct);
                return Results.Redirect($"/signup?license={key}");
            }
            return license.OrganizationId is null
                ? Results.Redirect($"/signup?license={key}")
                : Results.Redirect("/login?appsumo=existing");
        }).AllowAnonymous().RequireRateLimiting("auth");

        app.MapPost("/api/appsumo/signup", (SignupRequest req, HttpContext http, KellaDbContext db, OrgContext org,
            IPasswordHasher<User> hasher, AppSumoLicenseService licenses, PlanLimitService plans,
            SmtpNotification smtp, IConfiguration config, CancellationToken ct) =>
            SignupAsync(req, http, db, org, hasher, licenses, plans, smtp, config, requireLicense: true, ct))
            .AllowAnonymous().RequireRateLimiting("auth");

        // Support lookup by license key (L8). Operator-only: the caller's email
        // must be in Kella:Support:Emails, so org admins cannot browse other
        // customers' licenses. AppSumo gives support only the license key.
        app.MapGet("/api/support/licenses/{key:guid}", async (Guid key, HttpContext http,
            KellaDbContext db, IConfiguration config, CancellationToken ct) =>
        {
            var allowed = (config["Kella:Support:Emails"] ?? "")
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var email = http.User.FindFirst("email")?.Value;
            if (email is null || !allowed.Contains(email, StringComparer.OrdinalIgnoreCase))
                return Results.NotFound();
            var license = await db.AppSumoLicenses.AsNoTracking().SingleOrDefaultAsync(l => l.LicenseKey == key, ct);
            if (license is null) return Results.NotFound();
            var organization = license.OrganizationId is Guid orgId
                ? await db.Organizations.AsNoTracking().Where(o => o.Id == orgId)
                    .Select(o => new { o.Id, o.Name, o.DisabledAt }).SingleOrDefaultAsync(ct)
                : null;
            var events = await db.AppSumoEvents.AsNoTracking().Where(e => e.LicenseKey == key)
                .OrderByDescending(e => e.ReceivedAt).Take(50)
                .Select(e => new { e.Event, e.EventTimestamp, e.CreatedAt, e.ReceivedAt }).ToListAsync(ct);
            return Results.Ok(new
            {
                license.LicenseKey, license.Tier, license.Status, license.OrganizationId,
                license.ActivatedAt, license.DeactivatedAt, license.LastEvent, license.LastEventAt,
                organization, events,
            });
        }).RequireAuthorization().AddEndpointFilter<AdminFilter>();

        // Direct Lite self-signup (no license): Tier 1 plan, card-free.
        app.MapPost("/api/auth/signup", (SignupRequest req, HttpContext http, EditionState edition, KellaDbContext db, OrgContext org,
            IPasswordHasher<User> hasher, AppSumoLicenseService licenses, PlanLimitService plans,
            SmtpNotification smtp, IConfiguration config, CancellationToken ct) =>
            edition.IsLite
                ? SignupAsync(req, http, db, org, hasher, licenses, plans, smtp, config, requireLicense: false, ct)
                : Task.FromResult(Results.NotFound()))
            .AllowAnonymous().RequireRateLimiting("auth");
    }

    private static async Task<IResult> SignupAsync(SignupRequest req, HttpContext http, KellaDbContext db, OrgContext org,
        IPasswordHasher<User> hasher, AppSumoLicenseService licenses, PlanLimitService plans,
        SmtpNotification smtp, IConfiguration config, bool requireLicense, CancellationToken ct)
    {
        var email = req.Email.Trim().ToLowerInvariant();
        if (req.Name.Trim().Length is < 1 or > 120 || req.OrganizationName.Trim().Length is < 1 or > 120 ||
            !email.Contains('@') || email.Length > 254 || req.Password.Length < 10)
            return Results.Problem("Name, organization, a valid email and a password of at least 10 characters are required.", statusCode: 400);

        AppSumoLicense? license = null;
        if (requireLicense)
        {
            if (req.LicenseKey is not Guid key) return Results.Problem("A license key is required.", statusCode: 400);
            license = await db.AppSumoLicenses.SingleOrDefaultAsync(l => l.LicenseKey == key, ct);
            if (license is null) return Results.Problem("This license was not found.", statusCode: 404);
            if (license.OrganizationId is not null)
                return Results.Problem("This license is already attached to an account. Sign in instead.", statusCode: 409);
            if (license.Status == "deactivated")
                return Results.Problem("This license was deactivated.", statusCode: 403);
        }
        // Email is globally unique in the users table; check before creating anything.
        if (await db.Users.IgnoreQueryFilters().AnyAsync(u => u.Email == email, ct))
            return Results.Problem("An account with this email already exists. Sign in instead.", statusCode: 409);

        var organization = new Organization { Name = req.OrganizationName.Trim(), Plan = "lite", Language = "en" };
        var owner = new User
        {
            OrganizationId = organization.Id, Email = email, Name = req.Name.Trim(), Role = UserRole.Owner,
        };
        owner.PasswordHash = hasher.HashPassword(owner, req.Password);
        db.Organizations.Add(organization);
        db.Users.Add(owner);
        org.Set(organization.Id);

        if (license is not null)
        {
            license.OrganizationId = organization.Id;
            license.Status = "active";
            license.ActivatedAt ??= DateTimeOffset.UtcNow;
            license.DeactivatedAt = null;
            license.UpdatedAt = DateTimeOffset.UtcNow;
            await licenses.ApplyPlanAsync(license, ct);
        }
        else
        {
            var plan = plans.TierDefaults(organization.Id, 1);
            plan.Source = "direct";
            db.PlanLimits.Add(plan);
        }
        db.AuditLog.Add(new AuditEntry
        {
            OrganizationId = organization.Id, ActorType = "user", ActorId = owner.Id.ToString(),
            Verb = license is null ? "auth.signup" : "appsumo.signup",
            Target = license is null ? $"user:{owner.Id}" : $"license:{license.LicenseKey}",
        });
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException ex) when (ex.InnerException is Npgsql.PostgresException { SqlState: "23505" })
        { return Results.Problem("An account with this email already exists. Sign in instead.", statusCode: 409); }

        // Direct signup must verify email before agent enrollment; AppSumo
        // buyers are already verified by AppSumo. TOTP setup happens at
        // first sign-in either way (existing login flow forces it).
        var emailSent = false;
        if (license is not null) owner.EmailVerifiedAt = DateTimeOffset.UtcNow;
        else emailSent = await EmailVerification.IssueAsync(owner, smtp, config, http, ct);
        await db.SaveChangesAsync(ct);
        return Results.Created("/api/auth/me", new
        {
            organizationId = organization.Id, email, totpSetupRequired = true,
            emailVerificationRequired = license is null, emailSent,
        });
    }
}
