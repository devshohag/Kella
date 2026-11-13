using Kella.Infrastructure.Pipeline;

namespace Kella.Tests;

public sealed class RulePolicyTests
{
    [Theory]
    [InlineData(null, "enforce", null, "alert-only")]
    [InlineData(null, null, "enforce", "alert-only")]
    [InlineData(null, "enforce", "enforce", "enforce")]
    [InlineData("alert-only", "enforce", "enforce", "alert-only")]
    [InlineData("disabled", "enforce", "enforce", "disabled")]
    [InlineData(null, "disabled", "enforce", "disabled")]
    [InlineData(null, "enforce", "disabled", "disabled")]
    [InlineData(null, "alert-only", "enforce", "alert-only")]
    [InlineData("approval-required", "enforce", "enforce", "approval-required")]
    [InlineData(null, "approval-required", "enforce", "approval-required")]
    [InlineData(null, "enforce", "approval-required", "approval-required")]
    [InlineData(null, null, "approval-required", "alert-only")]
    public void Both_attributions_must_allow_enforcement(string? organizationMode, string? workspaceMode, string? customerMode, string expected)
    {
        const string code = "mail.outbound_spike";
        var scopeId = Guid.NewGuid();
        var settings = new Dictionary<string, string>();
        if (organizationMode is not null) settings.Add(RulePolicy.Key(code, null), organizationMode);
        if (workspaceMode is not null) settings.Add(RulePolicy.Key(code, scopeId), workspaceMode);
        if (customerMode is not null) settings.Add(RulePolicy.Key(code, null, scopeId), customerMode);
        Assert.Equal(expected, RulePolicy.Resolve(settings, code, scopeId, scopeId));
    }
}
