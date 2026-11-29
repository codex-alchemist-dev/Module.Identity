using Cdax.Core;

namespace Cdax.Identity.Tests;

public sealed class TwoFactorRulesTests
{
    [Theory]
    [InlineData(false, false, TwoFactorPolicy.Optional)]
    [InlineData(true, false, TwoFactorPolicy.Optional)]
    [InlineData(false, true, TwoFactorPolicy.Optional)]
    [InlineData(true, true, TwoFactorPolicy.RequiredForElevated)]
    public void Floor_is_required_for_elevated_only_on_a_public_multi_human_install(bool multiHuman, bool publiclyReachable, TwoFactorPolicy expected) =>
        Assert.Equal(expected, TwoFactorRules.Floor(multiHuman, publiclyReachable));

    [Fact]
    public void Value_below_the_floor_is_refused_with_a_message()
    {
        var accepted = TwoFactorRules.TryValidate(TwoFactorPolicy.Optional, multiHuman: true, publiclyReachable: true, out var error);

        Assert.False(accepted);
        Assert.Contains("below the floor", error, StringComparison.Ordinal);
    }

    [Fact]
    public void Value_at_or_above_the_floor_is_accepted()
    {
        Assert.True(TwoFactorRules.TryValidate(TwoFactorPolicy.RequiredForElevated, true, true, out var atFloor));
        Assert.Null(atFloor);
        Assert.True(TwoFactorRules.TryValidate(TwoFactorPolicy.RequiredForAll, true, true, out _));
        Assert.True(TwoFactorRules.TryValidate(TwoFactorPolicy.Optional, multiHuman: false, publiclyReachable: true, out _));
    }

    [Fact]
    public void Effective_policy_is_raised_to_the_floor_and_never_lowered()
    {
        Assert.Equal(TwoFactorPolicy.RequiredForElevated, TwoFactorRules.Effective(TwoFactorPolicy.Optional, true, true));
        Assert.Equal(TwoFactorPolicy.RequiredForAll, TwoFactorRules.Effective(TwoFactorPolicy.RequiredForAll, true, true));
        Assert.Equal(TwoFactorPolicy.Optional, TwoFactorRules.Effective(TwoFactorPolicy.Optional, false, false));
    }

    [Fact]
    public void Optional_policy_is_always_satisfied()
    {
        Assert.True(TwoFactorRules.IsSatisfied(TwoFactorPolicy.Optional, elevated: true, []));
    }

    [Fact]
    public void Elevated_principal_needs_two_distinct_classes_under_required_for_elevated()
    {
        Assert.False(TwoFactorRules.IsSatisfied(TwoFactorPolicy.RequiredForElevated, true, [SignInFactorClass.Passkey]));
        Assert.False(TwoFactorRules.IsSatisfied(TwoFactorPolicy.RequiredForElevated, true, [SignInFactorClass.Passkey, SignInFactorClass.Passkey]));
        Assert.True(TwoFactorRules.IsSatisfied(TwoFactorPolicy.RequiredForElevated, true, [SignInFactorClass.Passkey, SignInFactorClass.DeviceBiometric]));
    }

    [Fact]
    public void Non_elevated_principal_is_not_required_under_required_for_elevated()
    {
        Assert.True(TwoFactorRules.IsSatisfied(TwoFactorPolicy.RequiredForElevated, elevated: false, [SignInFactorClass.Passkey]));
    }

    [Fact]
    public void Required_for_all_applies_to_everyone()
    {
        Assert.False(TwoFactorRules.IsSatisfied(TwoFactorPolicy.RequiredForAll, elevated: false, [SignInFactorClass.HardwareKey]));
        Assert.True(TwoFactorRules.IsSatisfied(TwoFactorPolicy.RequiredForAll, elevated: false, [SignInFactorClass.HardwareKey, SignInFactorClass.RefreshCredential]));
    }

    [Fact]
    public void Unknown_policy_value_is_rejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => TwoFactorRules.IsSatisfied((TwoFactorPolicy)99, true, []));
    }

    [Fact]
    public void Null_factor_list_is_rejected()
    {
        Assert.Throws<ArgumentNullException>(() => TwoFactorRules.IsSatisfied(TwoFactorPolicy.RequiredForAll, true, null!));
    }
}
