using System.Threading.RateLimiting;
using System.Security.Claims;
using Kella.Api;
using Kella.Api.Auth;
using Kella.Api.Endpoints;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Security;
using Kella.Infrastructure.Data;
using Kella.Api.Administration;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

if (args is ["db-migrate"])
{
    var connection = Environment.GetEnvironmentVariable("ConnectionStrings__Postgres");
    if (string.IsNullOrWhiteSpace(connection))
    {
        Console.Error.WriteLine("Set ConnectionStrings__Postgres to the database owner connection.");
        Environment.ExitCode = 2;
        return;
    }
    await using var database = new KellaDbContext(
        new DbContextOptionsBuilder<KellaDbContext>().UseNpgsql(connection).Options, new OrgContext());
    await database.Database.MigrateAsync();
    return;
}

if (args is ["health-probe"])
{
    using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(4) };
    try
    {
        using var response = await http.GetAsync("http://127.0.0.1:5080/health");
        Environment.ExitCode = response.IsSuccessStatusCode ? 0 : 1;
    }
    catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException) { Environment.ExitCode = 1; }
    return;
}

if (args is ["org-admin", .. var command])
{
    Environment.ExitCode = await OrganizationAdminCommand.RunAsync(command, CancellationToken.None);
    return;
}

var builder = WebApplication.CreateBuilder(args);
var edition = Kella.Api.Edition.Parse(builder.Configuration);
builder.Services.AddSingleton(new Kella.Api.EditionState(edition));

// Behind Caddy every request arrives from the proxy container, so rate limits and
// audit logs must use the forwarded client address (docs/REVIEW-2026-11-19.md §1).
// Only the configured proxy network is trusted; production refuses to start
// without it rather than silently sharing one rate-limit bucket for everyone.
var proxyNetwork = builder.Configuration["Kella:ForwardedHeaders:ProxyNetwork"];
if (builder.Environment.IsProduction() && string.IsNullOrWhiteSpace(proxyNetwork))
    throw new InvalidOperationException(
        "Set Kella__ForwardedHeaders__ProxyNetwork to the reverse-proxy network CIDR (for example 172.30.17.0/24) in Production.");
if (!string.IsNullOrWhiteSpace(proxyNetwork))
    builder.Services.AddSingleton(Microsoft.Extensions.Options.Options.Create(
        Kella.Api.ForwardedHeadersSetup.CreateOptions(proxyNetwork)));

builder.Services.AddSingleton<Kella.Infrastructure.Ai.AiKeyCipher>();
builder.Services.AddSingleton<Kella.Infrastructure.Ai.AiProviderFactory>();
builder.Services.AddScoped<Kella.Infrastructure.Reports.OperationalReports>();
builder.Services.AddDataProtection();

builder.Services.AddKellaInfrastructure(builder.Configuration);
builder.Services.AddProblemDetails();
builder.Services.ConfigureHttpJsonOptions(o =>
    o.SerializerOptions.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter())); // enums as "Succeeded", not 3
builder.Services.AddRequestDecompression(); // agent sends gzip event batches
builder.Services.AddCors(o => o.AddDefaultPolicy(p => p
    .WithOrigins(builder.Configuration.GetSection("Kella:WebOrigins").Get<string[]>() ?? ["http://localhost:5173"])
    .AllowAnyHeader().AllowAnyMethod().AllowCredentials()));

// Auth (SPEC §5, §16). The signing key comes from configuration and must never be committed for production.
var jwt = builder.Configuration.GetSection(JwtOptions.Section).Get<JwtOptions>() ?? new JwtOptions();
jwt.Validate();
builder.Services.AddSingleton(jwt);
builder.Services.AddSingleton<AuthTokens>();
builder.Services.AddSingleton<IPasswordHasher<User>, PasswordHasher<User>>();
builder.Services.AddSingleton<DevOrgState>();

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer(o =>
{
    o.MapInboundClaims = false;
    o.TokenValidationParameters = new TokenValidationParameters
    {
        ValidIssuer = jwt.Issuer,
        ValidAudience = jwt.Audience,
        IssuerSigningKey = jwt.SigningKey,
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateIssuerSigningKey = true,
        ValidateLifetime = true,
        ClockSkew = TimeSpan.FromSeconds(30),
        NameClaimType = "name",
    };
    o.Events = new JwtBearerEvents
    {
        OnMessageReceived = ctx =>
        {
            if (string.IsNullOrEmpty(ctx.Request.Headers.Authorization) &&
                ctx.Request.Cookies.TryGetValue(AuthTokens.AccessCookie, out var token))
                ctx.Token = token;
            return Task.CompletedTask;
        },
        OnTokenValidated = async ctx =>
        {
            if (ctx.Principal?.FindFirst("typ")?.Value != AuthTokens.AccessType)
            {
                ctx.Fail("Not an access token.");
                return;
            }
            if (!Guid.TryParse(ctx.Principal.FindFirst("org")?.Value, out var id) ||
                !Guid.TryParse(ctx.Principal.FindFirst("sub")?.Value, out var userId) ||
                !Guid.TryParse(ctx.Principal.FindFirst("sid")?.Value, out var sessionId))
            {
                ctx.Fail("Invalid session claims.");
                return;
            }
            var db = ctx.HttpContext.RequestServices.GetRequiredService<KellaDbContext>();
            var ct = ctx.HttpContext.RequestAborted;
            if (!await db.IsOrganizationActiveAsync(id, ct))
            {
                ctx.Fail("Organization is unavailable.");
                return;
            }
            var now = DateTimeOffset.UtcNow;
            using var validationScope = ctx.HttpContext.RequestServices.CreateScope();
            validationScope.ServiceProvider.GetRequiredService<OrgContext>().Set(id);
            var scopedDb = validationScope.ServiceProvider.GetRequiredService<KellaDbContext>();
            var access = await (from session in scopedDb.AuthSessions
                join user in scopedDb.Users on new { session.OrganizationId, Id = session.UserId }
                    equals new { user.OrganizationId, user.Id }
                where session.OrganizationId == id && session.UserId == userId && session.Id == sessionId &&
                    session.RevokedAt == null && session.ExpiresAt > now &&
                    (user.LockoutUntil == null || user.LockoutUntil <= now)
                select new { user.Role, user.WorkspaceAccessId, user.TenantAccessId }).SingleOrDefaultAsync(ct);
            if (access is null || access.Role.ToString() != ctx.Principal.FindFirst("role")?.Value)
            {
                ctx.Fail("Session is unavailable or permissions changed.");
                return;
            }
            var identity = (ClaimsIdentity)ctx.Principal.Identity!;
            if (access.WorkspaceAccessId is Guid workspace)
                identity.AddClaim(new Claim("workspace_access", workspace.ToString()));
            if (access.TenantAccessId is Guid tenant)
                identity.AddClaim(new Claim("tenant_access", tenant.ToString()));
        },
    };
});
builder.Services.AddAuthorization();

builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    AddPolicy("auth", "AuthPermitLimit", 10);
    AddPolicy("session", "SessionPermitLimit", 60);
    AddPolicy("enrollment", "EnrollmentPermitLimit", 30);
    AddPolicy("webhook", "WebhookPermitLimit", 300);
    AddPolicy("analysis", "AnalysisPermitLimit", 12);

    void AddPolicy(string name, string configKey, int defaultLimit)
    {
        var permitLimit = builder.Configuration.GetValue($"Kella:RateLimits:{configKey}", defaultLimit);
        o.AddPolicy(name, ctx => RateLimitPartition.GetFixedWindowLimiter(
            ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = permitLimit,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
            }));
    }
});

// Single-process mode: run the rule engine inside the API (default in Development).
var runPipelineInApi = builder.Configuration.GetValue("Kella:RunPipelineInApi", builder.Environment.IsDevelopment());
if (runPipelineInApi || !string.IsNullOrWhiteSpace(builder.Configuration["Nats:Url"]))
    builder.Services.AddHostedService<Kella.Infrastructure.Pipeline.EventReceiptPublisher>();
if (runPipelineInApi)
    builder.Services.AddKellaPipeline();

var app = builder.Build();

// Eagerly validate command signing key at startup (SPEC §8.5, §16)
app.Services.GetRequiredService<CommandSigner>();

var devMode = app.Environment.IsDevelopment() || app.Environment.IsEnvironment("Testing");
var devBypass = devMode && app.Configuration.GetValue("Kella:DevOrg:Enabled", true);

await DatabaseSeeder.InitializeAsync(app, devBypass);

app.UseExceptionHandler();
app.UseLiteEditionGate(edition);
if (!string.IsNullOrWhiteSpace(proxyNetwork))
    app.UseForwardedHeaders(); // before the rate limiter partitions by client IP
app.UseRequestDecompression();
app.UseCors();
app.UseRateLimiter();
app.Use(async (ctx, next) =>
{
    var request = ctx.Request;
    var browserMutation = request.Path.StartsWithSegments("/api") &&
        !HttpMethods.IsGet(request.Method) && !HttpMethods.IsHead(request.Method) &&
        !HttpMethods.IsOptions(request.Method) &&
        (request.Path.StartsWithSegments("/api/auth") || request.Cookies.ContainsKey(AuthTokens.AccessCookie));
    if (browserMutation && request.Headers["X-Kella-Request"] != "1")
    {
        ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
        return;
    }
    await next();
});
app.UseAuthentication();
app.UseAuthorization();

// Every authenticated request runs as the organization in its token; the EF query filter enforces isolation.
app.Use(async (ctx, next) =>
{
    if (ctx.User.Identity?.IsAuthenticated == true)
    {
        var orgClaim = ctx.User.FindFirst("org")?.Value;
        if (Guid.TryParse(orgClaim, out var organizationId))
            ctx.RequestServices.GetRequiredService<OrgContext>().Set(organizationId);
    }
    await next();
});

// Lite refund grace (L6): a deactivated license makes the dashboard read-only
// immediately; agent events keep flowing for 7 days (checked at ingest).
app.Use(async (ctx, next) =>
{
    var mutation = ctx.Request.Path.StartsWithSegments("/api") &&
        !HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method) &&
        !HttpMethods.IsOptions(ctx.Request.Method) &&
        !ctx.Request.Path.StartsWithSegments("/api/auth") &&
        !ctx.Request.Path.StartsWithSegments("/api/appsumo") &&
        !ctx.Request.Path.StartsWithSegments("/api/agent");
    if (mutation && ctx.User.Identity?.IsAuthenticated == true &&
        Guid.TryParse(ctx.User.FindFirst("org")?.Value, out var orgId))
    {
        var licenses = ctx.RequestServices.GetRequiredService<Kella.Infrastructure.Licensing.AppSumoLicenseService>();
        if (await licenses.DeactivatedLicenseAsync(orgId, ctx.RequestAborted) is not null)
        {
            ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
            await ctx.Response.WriteAsJsonAsync(new { error = "license_inactive", message = "This license was deactivated. The dashboard is read-only during the grace period." });
            return;
        }
    }
    await next();
});

if (devBypass)
{
    app.UseDevOrg();
    app.Logger.LogWarning(
        "Development mode: dashboard runs as the demo organization without login. Enrollment key: {Key}",
        DatabaseSeeder.DevEnrollmentKey);
}

app.MapEditionEndpoints(edition);
app.MapInstallEndpoints();
app.MapAppSumoEndpoints();
app.MapGet("/health", () => Results.Ok(new { status = "ok" })).AllowAnonymous();
app.MapAuthEndpoints();
app.MapAgentEndpoints();
app.MapDashboardEndpoints(requireAuth: !devBypass);
app.MapPlanEndpoints(requireAuth: !devBypass);
app.MapMonitorEndpoints(requireAuth: !devBypass);
app.MapBlacklistEndpoints(requireAuth: !devBypass);
app.MapIncidentEndpoints();
app.MapAiSettingsEndpoints();
app.MapMcpEndpoints();
app.MapIncidentAnalysisEndpoints();
app.MapReportEndpoints();
app.MapTenantEndpoints(requireAuth: !devBypass);
app.MapOwnershipEndpoints(requireAuth: !devBypass);
app.MapGuardEndpoints(requireAuth: !devBypass);
app.MapMailFilterEndpoints();
app.MapVoiceEndpoints();
app.MapInfrastructureEndpoints(requireAuth: !devBypass);
app.MapWebhookEndpoints();
app.MapProcessingEndpoints();
app.MapAgentCredentialEndpoints();
app.MapActionPolicyEndpoints();
app.MapDiagnosticEndpoints();
app.MapGraphEndpoints();

app.Run();

public partial class Program;
