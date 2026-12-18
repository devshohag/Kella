using Kella.Core;
using Kella.Core.Domain;

namespace Kella.Tests;

// Reviewer round 2: rule-based plain-language incident line, no AI needed.
public class IncidentPlainLineTests
{
    [Fact]
    public void Ssh_block_line_uses_real_evidence_and_action()
    {
        var incident = new Incident
        {
            Type = "ssh", Subtype = "ssh.bruteforce",
            Title = "SSH password guessing from 45.1.2.3",
            Summary = "12 failed logins from 45.1.2.3 in 10 minutes.",
        };
        var line = IncidentPlainLine.Describe(incident,
            new Dictionary<string, string>
            { ["sourceIp"] = "45.1.2.3", ["failures"] = "12", ["windowMinutes"] = "10" },
            "Block 45.1.2.3 for 24 hours");
        Assert.Equal(
            "45.1.2.3 failed SSH login 12 times in 10 minutes — Block 45.1.2.3 for 24 hours.", line);
    }

    [Fact]
    public void Missing_evidence_never_invents_numbers()
    {
        var incident = new Incident
        {
            Type = "ssh", Subtype = "ssh.bruteforce",
            Title = "SSH password guessing", Summary = "Repeated failed logins.",
        };
        Assert.Equal("Repeated failed logins.", IncidentPlainLine.Describe(incident));
    }

    [Fact]
    public void Down_line_explains_consequence()
    {
        var incident = new Incident
        { Type = "uptime", Subtype = "uptime.down", Title = "shop.example.com is down" };
        Assert.Contains("visitors likely cannot reach it", IncidentPlainLine.Describe(incident));
    }
}
