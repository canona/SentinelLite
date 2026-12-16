using SentinelLite.Core.Model;
using SentinelLite.Core.Whitelisting;

namespace SentinelLite.Tests.Core;

public sealed class WhitelistMatcherTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 16, 0, 0, 0, TimeSpan.Zero);
    private static readonly FileIdentity File = new("/opt/a", 10, Now, "AAAA");

    private static WhitelistEntry Entry(string sha = "aaaa", string signer = "CN=V", DateTimeOffset? expires = null, string path = "/opt/a") =>
        new(1, path, sha, signer, "đã kiểm tra", Now.AddDays(-1), expires);

    [Fact]
    public void Matches_same_path_hash_signer_case_insensitive_hash()
    {
        var m = WhitelistMatcher.Evaluate([Entry()], File, "CN=V", Now);
        Assert.Equal(WhitelistMatchKind.Match, m.Kind);
        Assert.Contains("đã kiểm tra", m.Note, StringComparison.Ordinal);
    }

    [Fact]
    public void Hash_change_invalidates_whitelist()
    {
        var m = WhitelistMatcher.Evaluate([Entry(sha: "BBBB")], File, "CN=V", Now);
        Assert.Equal(WhitelistMatchKind.FileChanged, m.Kind);
        Assert.NotNull(m.Note);
    }

    [Fact]
    public void Signer_change_invalidates_whitelist()
    {
        var m = WhitelistMatcher.Evaluate([Entry()], File, "CN=Other", Now);
        Assert.Equal(WhitelistMatchKind.FileChanged, m.Kind);
    }

    [Fact]
    public void Unsigned_file_whitelisted_with_empty_signer()
    {
        var m = WhitelistMatcher.Evaluate([Entry(signer: "")], File, null, Now);
        Assert.Equal(WhitelistMatchKind.Match, m.Kind);
    }

    [Fact]
    public void Expired_entry_warns_again()
    {
        var m = WhitelistMatcher.Evaluate([Entry(expires: Now)], File, "CN=V", Now);
        Assert.Equal(WhitelistMatchKind.Expired, m.Kind);
    }

    [Fact]
    public void Not_yet_expired_matches()
    {
        Assert.Equal(WhitelistMatchKind.Match, WhitelistMatcher.Evaluate([Entry(expires: Now.AddSeconds(1))], File, "CN=V", Now).Kind);
    }

    [Fact]
    public void Valid_entry_wins_over_stale_entries()
    {
        var m = WhitelistMatcher.Evaluate([Entry(sha: "old"), Entry(expires: Now.AddDays(-2)), Entry()], File, "CN=V", Now);
        Assert.Equal(WhitelistMatchKind.Match, m.Kind);
    }

    [Fact]
    public void Other_path_or_no_identity_no_match()
    {
        Assert.Equal(WhitelistMatchKind.None, WhitelistMatcher.Evaluate([Entry(path: "/opt/b")], File, "CN=V", Now).Kind);
        Assert.Equal(WhitelistMatchKind.None, WhitelistMatcher.Evaluate([Entry()], null, "CN=V", Now).Kind);
    }
}
