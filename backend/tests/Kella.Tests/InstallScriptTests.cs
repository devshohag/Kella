using System.Net;
using Kella.Api.Endpoints;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace Kella.Tests;

// One-command install: GET /install.sh bakes cloud URL, release URL and the
// pinned release public key; the enrollment key is never in the script.
public class InstallScriptTests(WebApplicationFactory<Program> factory)
    : IClassFixture<WebApplicationFactory<Program>>
{
    private const string PublicKey =
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAtesttesttesttesttesttesttesttesttest=\n-----END PUBLIC KEY-----";

    private static IConfiguration Config(params (string Key, string Value)[] values) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(values.Select(v =>
                new KeyValuePair<string, string?>(v.Key, v.Value)))
            .Build();

    [Fact]
    public void Render_bakes_cloud_release_and_public_key()
    {
        var script = InstallEndpoints.RenderInstallScript(Config(
            ("Kella:PublicApiUrl", "https://app.kella.example/"),
            ("Kella:Install:ReleaseUrl", "https://app.kella.example/releases"),
            ("Kella:Install:ReleasePublicKey", PublicKey)));

        Assert.NotNull(script);
        Assert.Contains("baked_cloud='https://app.kella.example'", script);
        Assert.Contains("baked_release_url='https://app.kella.example/releases'", script);
        Assert.Contains("BEGIN PUBLIC KEY", script);
        Assert.DoesNotContain("'__KELLA_", script); // no unreplaced placeholders
        Assert.DoesNotContain("PRIVATE KEY", script);
        // Audit 2026-12-18: fresh installs must enforce, not dry-run.
        Assert.Contains("\"dryRun\": False", script);
        Assert.DoesNotContain("\"dryRun\": True", script);
    }

    [Fact]
    public void Render_defaults_release_url_to_cloud_releases()
    {
        var directory = Directory.CreateTempSubdirectory("kella-install-test");
        try
        {
            File.WriteAllText(Path.Combine(directory.FullName, "release-public.pem"), PublicKey);
            var script = InstallEndpoints.RenderInstallScript(Config(
                ("Kella:PublicApiUrl", "https://app.kella.example"),
                ("Kella:Install:ReleaseDirectory", directory.FullName)));
            Assert.NotNull(script);
            Assert.Contains("baked_release_url='https://app.kella.example/releases'", script);
            Assert.Contains("BEGIN PUBLIC KEY", script);
        }
        finally { directory.Delete(recursive: true); }
    }

    [Theory]
    [InlineData("http://app.kella.example", "https://app.kella.example/releases")] // cloud must be HTTPS
    [InlineData("https://app.kella.example", "http://app.kella.example/releases")] // release must be HTTPS
    public void Render_rejects_non_https(string cloud, string releaseUrl)
    {
        Assert.Null(InstallEndpoints.RenderInstallScript(Config(
            ("Kella:PublicApiUrl", cloud),
            ("Kella:Install:ReleaseUrl", releaseUrl),
            ("Kella:Install:ReleasePublicKey", PublicKey))));
    }

    [Fact]
    public void Render_rejects_private_key_and_unconfigured()
    {
        Assert.Null(InstallEndpoints.RenderInstallScript(Config(
            ("Kella:PublicApiUrl", "https://app.kella.example"),
            ("Kella:Install:ReleaseUrl", "https://app.kella.example/releases"),
            ("Kella:Install:ReleasePublicKey",
                "-----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----"))));
        Assert.Null(InstallEndpoints.RenderInstallScript(Config()));
    }

    [Fact]
    public void Install_command_is_one_line()
    {
        Assert.Equal(
            "curl -fsSL https://app.kella.example/install.sh | sudo sh -s -- --key kella_abc123",
            InstallEndpoints.InstallCommand("https://app.kella.example", "kella_abc123"));
    }

    [Fact]
    public void Embedded_installer_matches_deploy_copy()
    {
        // Repo checkout only: the Docker image ships the embedded copy.
        var deploy = Path.Combine(AppContext.BaseDirectory,
            "..", "..", "..", "..", "..", "..", "deploy", "install.sh");
        if (!File.Exists(deploy)) return;
        var script = InstallEndpoints.RenderInstallScript(Config(
            ("Kella:PublicApiUrl", "https://app.kella.example"),
            ("Kella:Install:ReleaseUrl", "https://app.kella.example/releases"),
            ("Kella:Install:ReleasePublicKey", PublicKey)));
        Assert.NotNull(script);
        var expected = File.ReadAllText(deploy)
            .Replace("__KELLA_CLOUD_URL__", "https://app.kella.example")
            .Replace("__KELLA_RELEASE_URL__", "https://app.kella.example/releases")
            .Replace("__KELLA_RELEASE_PUBLIC_KEY_PEM__", PublicKey);
        Assert.Equal(expected, script);
    }

    [Fact]
    public async Task Install_sh_endpoint_serves_script_anonymously()
    {
        var configured = factory.WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Development");
            b.UseSetting("ConnectionStrings:Postgres", "");
            b.UseSetting("Kella:Jwt:Key", "kella-testing-only-signing-key-32b");
            b.UseSetting("Kella:Jwt:SecureCookies", "false");
            b.UseSetting("Kella:Seed:OwnerPassword", "test-owner-password");
            b.UseSetting("Kella:PublicApiUrl", "https://app.kella.example");
            b.UseSetting("Kella:Install:ReleaseUrl", "https://app.kella.example/releases");
            b.UseSetting("Kella:Install:ReleasePublicKey", PublicKey);
        });
        using var client = configured.CreateClient();
        using var response = await client.GetAsync("/install.sh");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("shellscript", response.Content.Headers.ContentType?.MediaType ?? "");
        var body = await response.Content.ReadAsStringAsync();
        Assert.StartsWith("#!/bin/sh", body);
        Assert.Contains("https://app.kella.example", body);
        Assert.DoesNotContain("'__KELLA_", body);
    }
}
