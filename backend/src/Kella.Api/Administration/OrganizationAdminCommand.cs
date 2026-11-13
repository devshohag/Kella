using System.ComponentModel.DataAnnotations;
using System.Text.Json;
using Kella.Core.Domain;
using Kella.Infrastructure;
using Kella.Infrastructure.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace Kella.Api.Administration;

/// <summary>Local operator command. Access is controlled by the host and the database credential.</summary>
public static class OrganizationAdminCommand
{
    public const string Usage = """
        org-admin list
        org-admin create <name> <owner-email> <owner-name> [en|bn]
        org-admin configure <organization-id> <name> <en|bn>
        org-admin disable <organization-id>
        """;

    public static async Task<int> RunAsync(string[] args, CancellationToken ct)
    {
        if (args is ["--help"])
        {
            Console.WriteLine(Usage);
            return 0;
        }

        var connection = Environment.GetEnvironmentVariable("ConnectionStrings__Postgres");
        if (string.IsNullOrWhiteSpace(connection))
        {
            Console.Error.WriteLine("Set ConnectionStrings__Postgres to the migrated Kella database.");
            return 2;
        }

        try
        {
            var options = new DbContextOptionsBuilder<KellaDbContext>().UseNpgsql(connection).Options;
            await using var db = new KellaDbContext(options, new OrgContext());
            return await ExecuteAsync(db, args, Environment.GetEnvironmentVariable("Kella__OrgAdmin__Actor"),
                Environment.GetEnvironmentVariable("Kella__OrgAdmin__OwnerPassword"), Console.Out, Console.Error, ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            Console.Error.WriteLine("Organization changed concurrently. Read its current state and retry.");
            return 1;
        }
        catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation })
        {
            Console.Error.WriteLine("The owner email is already registered.");
            return 1;
        }
        catch (Exception ex) when (ex is DbUpdateException or NpgsqlException or ArgumentException)
        {
            Console.Error.WriteLine("Database operation failed. Check the connection, permissions and migrations.");
            return 1;
        }
    }

    public static async Task<int> ExecuteAsync(KellaDbContext db, string[] args, string? actor,
        string? ownerPassword, TextWriter output, TextWriter error, CancellationToken ct)
    {
        if (args is ["list"])
        {
            var organizations = await db.Organizations.AsNoTracking().OrderBy(o => o.Name).ThenBy(o => o.Id)
                .Select(o => new { o.Id, o.Name, o.Language, o.DisabledAt }).ToListAsync(ct);
            await output.WriteLineAsync(JsonSerializer.Serialize(organizations));
            return 0;
        }

        if (string.IsNullOrWhiteSpace(actor) || actor.Length > 200)
            return await FailAsync("Set Kella__OrgAdmin__Actor to your operator identifier.", error);

        if (args.Length is 4 or 5 && args[0] == "create")
        {
            var name = args[1].Trim();
            var email = args[2].Trim().ToLowerInvariant();
            var ownerName = args[3].Trim();
            var language = args.Length == 5 ? args[4] : "en";
            if (!ValidName(name) || !ValidName(ownerName) || email.Length > 254 ||
                !new EmailAddressAttribute().IsValid(email) || !ValidLanguage(language) ||
                string.IsNullOrWhiteSpace(ownerPassword) || ownerPassword.Length is < 12 or > 1024)
                return await FailAsync("Provide valid names, email, language and an owner password of 12–1024 characters.", error);

            var organization = new Organization { Name = name, Language = language };
            var owner = new User { OrganizationId = organization.Id, Email = email, Name = ownerName, Role = UserRole.Owner };
            owner.PasswordHash = new PasswordHasher<User>().HashPassword(owner, ownerPassword);
            db.AddRange(organization, owner, Audit(organization, actor, "organization.created",
                JsonSerializer.Serialize(new { ownerId = owner.Id, name, language })));
            await db.SaveChangesAsync(ct);
            await output.WriteLineAsync(organization.Id.ToString());
            return 0;
        }

        if ((args is ["configure", _, _, _] or ["disable", _]) && Guid.TryParse(args[1], out var id))
        {
            var organization = await db.Organizations.FirstOrDefaultAsync(o => o.Id == id, ct);
            if (organization is null) return await FailAsync("Organization was not found.", error);

            if (args[0] == "disable")
            {
                if (organization.DisabledAt is not null) return 0;
                organization.DisabledAt = DateTimeOffset.UtcNow;
                db.AuditLog.Add(Audit(organization, actor, "organization.disabled", null));
            }
            else
            {
                var name = args[2].Trim();
                var language = args[3];
                if (!ValidName(name) || !ValidLanguage(language))
                    return await FailAsync("Provide a valid organization name and language (en or bn).", error);
                organization.Name = name;
                organization.Language = language;
                db.AuditLog.Add(Audit(organization, actor, "organization.configured",
                    JsonSerializer.Serialize(new { name, language })));
            }

            organization.UpdatedAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);
            return 0;
        }

        return await FailAsync(Usage, error);
    }

    private static bool ValidName(string name) => name.Length is > 0 and <= 200;
    private static bool ValidLanguage(string language) => language is "en" or "bn";

    private static AuditEntry Audit(Organization organization, string actor, string verb, string? data) =>
        new()
        {
            OrganizationId = organization.Id,
            ActorType = "system",
            ActorId = actor.Trim(),
            Verb = verb,
            Target = $"organization:{organization.Id}",
            DataJson = data,
        };

    private static async Task<int> FailAsync(string message, TextWriter error)
    {
        await error.WriteLineAsync(message);
        return 2;
    }
}
