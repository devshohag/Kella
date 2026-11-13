using System.Data.Common;
using Kella.Core;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Kella.Infrastructure.Data;

public sealed class OrganizationConnectionInterceptor(IOrgContext organization) : DbConnectionInterceptor
{
    public override void ConnectionOpened(DbConnection connection, ConnectionEndEventData eventData)
    {
        using var command = CreateScopeCommand(connection);
        if (command.ExecuteScalar() is null)
            throw new InvalidOperationException("Restricted database access requires a non-owner runtime role without RLS bypass.");
    }

    public override async Task ConnectionOpenedAsync(DbConnection connection, ConnectionEndEventData eventData,
        CancellationToken cancellationToken = default)
    {
        await using var command = CreateScopeCommand(connection);
        if (await command.ExecuteScalarAsync(cancellationToken) is null)
            throw new InvalidOperationException("Restricted database access requires a non-owner runtime role without RLS bypass.");
    }

    private DbCommand CreateScopeCommand(DbConnection connection)
    {
        var command = connection.CreateCommand();
        command.CommandText = """
            SELECT set_config('kella.organization_id', @organization, false)
            WHERE EXISTS (SELECT FROM pg_roles WHERE rolname = current_user AND NOT rolsuper AND NOT rolbypassrls)
              AND NOT pg_has_role((SELECT relowner FROM pg_class WHERE oid = 'public.workspaces'::regclass), 'USAGE')
            """;
        var parameter = command.CreateParameter();
        parameter.ParameterName = "organization";
        parameter.Value = organization.OrganizationId?.ToString() ?? "";
        command.Parameters.Add(parameter);
        return command;
    }
}
