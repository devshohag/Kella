namespace Kella.Core.Actions;

public enum ActionRiskTier { Recovery, Bounded, Disruptive, Destructive, Unsupported }

public static class ActionRisk
{
    public static ActionRiskTier Classify(string kind) => kind switch
    {
        ActionKinds.ReleaseSender or ActionKinds.UnblockIp or ActionKinds.RestoreSiteCpu => ActionRiskTier.Recovery,
        ActionKinds.BlockIp => ActionRiskTier.Bounded,
        ActionKinds.HoldSender or ActionKinds.CapSiteCpu => ActionRiskTier.Disruptive,
        ActionKinds.ResetMailboxPassword or ActionKinds.DeleteHeldMessages or
            ActionKinds.QuarantineSiteFile or ActionKinds.RestoreSiteFile => ActionRiskTier.Destructive,
        _ => ActionRiskTier.Unsupported,
    };
}
