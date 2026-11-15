namespace Kella.Core.Actions;

public enum ActionRiskTier { Recovery, Bounded, Disruptive, Destructive, Unsupported }

public static class ActionRisk
{
    public static ActionRiskTier Classify(string kind) => kind switch
    {
        ActionKinds.ReleaseSender or ActionKinds.UnblockIp or ActionKinds.RestoreSiteCpu or ActionKinds.RestoreVoiceTrunk => ActionRiskTier.Recovery,
        ActionKinds.BlockIp => ActionRiskTier.Bounded,
        ActionKinds.HoldSender or ActionKinds.CapSiteCpu or ActionKinds.RestrictVoiceTrunk => ActionRiskTier.Disruptive,
        ActionKinds.ResetMailboxPassword or ActionKinds.DeleteHeldMessages or
            ActionKinds.QuarantineSiteFile or ActionKinds.RestoreSiteFile => ActionRiskTier.Destructive,
        _ => ActionRiskTier.Unsupported,
    };
}
