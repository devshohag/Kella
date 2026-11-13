namespace Kella.Core.Actions;

public enum ActionRiskTier { Recovery, Bounded, Disruptive, Destructive, Unsupported }

public static class ActionRisk
{
    public static ActionRiskTier Classify(string kind) => kind switch
    {
        ActionKinds.ReleaseSender or ActionKinds.UnblockIp => ActionRiskTier.Recovery,
        ActionKinds.BlockIp => ActionRiskTier.Bounded,
        ActionKinds.HoldSender => ActionRiskTier.Disruptive,
        ActionKinds.ResetMailboxPassword or ActionKinds.DeleteHeldMessages => ActionRiskTier.Destructive,
        _ => ActionRiskTier.Unsupported,
    };
}
