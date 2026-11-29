namespace Cdax.Identity.Tests;

public sealed class SignInAudiencesTests
{
    [Theory]
    [InlineData("admin", true)]
    [InlineData("native", true)]
    [InlineData("Admin", false)]
    [InlineData("console", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Known_audiences_are_the_shared_defaults(string? audience, bool expected) =>
        Assert.Equal(expected, SignInAudiences.IsKnown(audience));

    [Fact]
    public void Rate_limit_bucket_name_is_stable()
    {
        Assert.Equal("signin", SignInRateLimitBuckets.SignIn);
    }
}
