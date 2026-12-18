using System.Reflection;

namespace Kella.Api.Endpoints;

// One-command agent install (SPEC §8.1):
//   curl -fsSL https://<lite-domain>/install.sh | sudo sh -s -- --key <key>
// The served script has the cloud URL, signed-release URL and pinned release
// public key baked in from configuration. The enrollment key is never baked
// in or accepted here; it only travels in the user's own command line.
public static class InstallEndpoints
{
    private static readonly string[] ReleaseFiles =
    [
        "release.json", "release.sig", "release-public.pem",
        "kella-agent-linux-amd64", "kella-agent-linux-arm64", "kella-agent.service",
    ];

    public static void MapInstallEndpoints(this WebApplication app)
    {
        app.MapGet("/install.sh", (IConfiguration cfg, HttpContext http) =>
        {
            var script = RenderInstallScript(cfg);
            if (script is null)
                return Results.Text(
                    "# Kella one-command install is not configured on this server yet.\n" +
                    "# Operator: set Kella__PublicApiUrl and mount the signed release bundle\n" +
                    "# (Kella__Install__ReleaseDirectory) or set Kella__Install__ReleaseUrl +\n" +
                    "# Kella__Install__ReleasePublicKey. See lite/docs/QUICKSTART.md.\n" +
                    "echo 'Kella install is not configured on this server yet.' >&2\nexit 1\n",
                    "text/x-shellscript; charset=utf-8", statusCode: StatusCodes.Status503ServiceUnavailable);
            http.Response.Headers.CacheControl = "no-cache";
            http.Response.Headers.XContentTypeOptions = "nosniff";
            return Results.Text(script, "text/x-shellscript; charset=utf-8");
        }).AllowAnonymous().RequireRateLimiting("webhook");

        app.MapGet("/releases/{file}", (string file, IConfiguration cfg, HttpContext http) =>
        {
            if (!ReleaseFiles.Contains(file, StringComparer.Ordinal)) return Results.NotFound();
            var directory = cfg["Kella:Install:ReleaseDirectory"];
            if (string.IsNullOrWhiteSpace(directory)) return Results.NotFound();
            var path = Path.Combine(directory, file);
            if (!File.Exists(path)) return Results.NotFound();
            http.Response.Headers.CacheControl = "public, max-age=300";
            http.Response.Headers.XContentTypeOptions = "nosniff";
            var contentType = file.EndsWith(".json", StringComparison.Ordinal)
                ? "application/json" : "application/octet-stream";
            return Results.File(path, contentType);
        }).AllowAnonymous().RequireRateLimiting("webhook");
    }

    public static string InstallCommand(string cloud, string enrollmentKey) =>
        InstallCommand(cloud, enrollmentKey, []);

    public static string InstallCommand(string cloud, string enrollmentKey, IReadOnlyList<string> allowlist)
    {
        var command = $"curl -fsSL {cloud}/install.sh | sudo sh -s -- --key {enrollmentKey}";
        foreach (var entry in allowlist)
            command += $" --allow-ip {entry}";
        return command;
    }

    public static string? PublicCloudUrl(IConfiguration cfg)
    {
        var configured = cfg["Kella:PublicApiUrl"];
        return Uri.TryCreate(configured, UriKind.Absolute, out var value) &&
            value.Scheme == Uri.UriSchemeHttps && value.UserInfo.Length == 0 &&
            value.Query.Length == 0 && value.Fragment.Length == 0
            ? value.AbsoluteUri.TrimEnd('/') : null;
    }

    // Null when the operator has not configured one-command install yet.
    public static string? RenderInstallScript(IConfiguration cfg)
    {
        var cloud = PublicCloudUrl(cfg);
        if (cloud is null) return null;

        var releaseUrl = cfg["Kella:Install:ReleaseUrl"];
        if (string.IsNullOrWhiteSpace(releaseUrl))
        {
            if (string.IsNullOrWhiteSpace(cfg["Kella:Install:ReleaseDirectory"])) return null;
            releaseUrl = cloud + "/releases";
        }
        if (!Uri.TryCreate(releaseUrl, UriKind.Absolute, out var release) ||
            release.Scheme != Uri.UriSchemeHttps || release.UserInfo.Length > 0 ||
            release.Query.Length > 0 || release.Fragment.Length > 0)
            return null;
        releaseUrl = release.AbsoluteUri.TrimEnd('/');

        var publicKey = ReadPublicKey(cfg);
        if (publicKey is null) return null;

        return Template()
            .Replace("__KELLA_CLOUD_URL__", cloud, StringComparison.Ordinal)
            .Replace("__KELLA_RELEASE_URL__", releaseUrl, StringComparison.Ordinal)
            .Replace("__KELLA_RELEASE_PUBLIC_KEY_PEM__", publicKey.Trim(), StringComparison.Ordinal);
    }

    private static string? ReadPublicKey(IConfiguration cfg)
    {
        var pem = cfg["Kella:Install:ReleasePublicKey"];
        if (string.IsNullOrWhiteSpace(pem))
        {
            var path = cfg["Kella:Install:ReleasePublicKeyPath"];
            if (string.IsNullOrWhiteSpace(path))
            {
                var directory = cfg["Kella:Install:ReleaseDirectory"];
                if (!string.IsNullOrWhiteSpace(directory))
                    path = Path.Combine(directory, "release-public.pem");
            }
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return null;
            pem = File.ReadAllText(path);
        }
        pem = pem.Replace("\\n", "\n", StringComparison.Ordinal).Trim();
        // Only a public key may ever be baked into a public script.
        if (!pem.Contains("-----BEGIN PUBLIC KEY-----", StringComparison.Ordinal) ||
            !pem.Contains("-----END PUBLIC KEY-----", StringComparison.Ordinal) ||
            pem.Contains("PRIVATE KEY", StringComparison.Ordinal))
            return null;
        return pem;
    }

    private static string Template()
    {
        var assembly = Assembly.GetExecutingAssembly();
        var name = assembly.GetManifestResourceNames()
            .Single(n => n.EndsWith("install.sh", StringComparison.Ordinal));
        using var stream = assembly.GetManifestResourceStream(name)!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }
}
