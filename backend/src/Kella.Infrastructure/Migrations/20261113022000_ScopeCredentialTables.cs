using Kella.Infrastructure.Data;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Kella.Infrastructure.Migrations;

[DbContext(typeof(KellaDbContext))]
[Migration("20261113022000_ScopeCredentialTables")]
public sealed class ScopeCredentialTables : Migration
{
    private static readonly string[] Tables = ["users", "servers", "enrollment_keys"];

    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.Sql("""
            CREATE FUNCTION public.kella_login_org(credential text) RETURNS uuid
            LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
            AS $$ SELECT "OrganizationId" FROM public.users WHERE "Email" = credential $$;
            CREATE FUNCTION public.kella_telegram_org(credential text) RETURNS uuid
            LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
            AS $$ SELECT (array_agg("OrganizationId"))[1] FROM public.users
                  WHERE "TelegramChatId" = credential HAVING count(*) = 1 $$;
            CREATE FUNCTION public.kella_agent_org(credential text) RETURNS uuid
            LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
            AS $$ SELECT (array_agg("OrganizationId"))[1] FROM public.servers
                  WHERE "KeyHash" = credential HAVING count(*) = 1 $$;
            CREATE FUNCTION public.kella_enrollment_org(credential text) RETURNS uuid
            LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog
            AS $$ SELECT "OrganizationId" FROM public.enrollment_keys WHERE "KeyHash" = credential $$;
            REVOKE ALL ON FUNCTION public.kella_login_org(text), public.kella_telegram_org(text),
                public.kella_agent_org(text), public.kella_enrollment_org(text) FROM PUBLIC;
            """);
        foreach (var table in Tables)
            migrationBuilder.Sql($"""
                ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY;
                CREATE POLICY organization_scope ON public.{table}
                    USING ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid)
                    WITH CHECK ("OrganizationId" = NULLIF(current_setting('kella.organization_id', true), '')::uuid);
                """);
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        foreach (var table in Tables)
            migrationBuilder.Sql($"DROP POLICY organization_scope ON public.{table}; ALTER TABLE public.{table} DISABLE ROW LEVEL SECURITY;");
        migrationBuilder.Sql("""
            DROP FUNCTION public.kella_login_org(text), public.kella_telegram_org(text),
                public.kella_agent_org(text), public.kella_enrollment_org(text);
            """);
    }
}
