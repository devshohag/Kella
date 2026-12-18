using Kella.Core.Domain;

namespace Kella.Core;

/// <summary>
/// Deterministic plain-language sentence for an incident, built only from
/// real incident/evidence fields — the no-AI, zero-cost explanation every
/// buyer sees in the dashboard and in alerts. Never invents numbers: when
/// evidence is missing it falls back to the incident's own summary/title.
/// </summary>
public static class IncidentPlainLine
{
    public static string Describe(Incident incident,
        IReadOnlyDictionary<string, string>? evidence = null, string? actionLabel = null)
    {
        evidence ??= new Dictionary<string, string>();
        var subtype = incident.Subtype ?? incident.Type;
        string? Get(string key) => evidence.TryGetValue(key, out var v) && v.Length > 0 ? v : null;

        switch (subtype)
        {
            case "ssh.bruteforce" or "mail.bruteforce_ip" or "voice.sip_bruteforce"
                or "windows.rdp_bruteforce":
            {
                var service = subtype switch
                {
                    "ssh.bruteforce" => "SSH",
                    "mail.bruteforce_ip" => "mail",
                    "voice.sip_bruteforce" => "SIP",
                    _ => "RDP",
                };
                if (Get("sourceIp") is { } ip && Get("failures") is { } failures)
                {
                    var window = Get("windowMinutes") is { } w ? $" in {w} minutes" : "";
                    var action = string.IsNullOrWhiteSpace(actionLabel)
                        ? "Kella blocks it automatically"
                        : actionLabel.Trim().TrimEnd('.');
                    return $"{ip} failed {service} login {failures} times{window} — {action}.";
                }
                break;
            }
            case "uptime.down":
                return $"{incident.Title} — repeated checks are failing, so visitors likely cannot reach it.";
            case "uptime.heartbeat_missed":
                return $"{incident.Title} — the expected check-in did not arrive, so the job or server may be stuck.";
            case "server.down":
                return $"{incident.Title} — the server stopped reporting, so it may be down or unreachable.";
            case "service.failed":
                return $"{incident.Title} — a system service has failed and may need a restart.";
            case "container.down":
                return $"{incident.Title} — a Docker container stopped or keeps restarting.";
            case "ssl.expiring":
                return $"{incident.Title} — renew the certificate before browsers start warning visitors.";
            case "domain.expiring":
                return $"{incident.Title} — renew the domain before it lapses and the site goes offline.";
            case "cve.exposed":
                return $"{incident.Title} — this vulnerability is known to be exploited, so update the package now.";
            case "server.ip_blacklisted" or "mail.ip_reputation":
                return $"{incident.Title} — mail from this server may land in spam until the listing is removed.";
        }
        var summary = incident.Summary.Trim();
        return summary.Length > 0 ? summary : incident.Title;
    }
}
