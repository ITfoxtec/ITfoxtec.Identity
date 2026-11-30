using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using ITfoxtec.Identity.Discovery;
using Xunit;

namespace ITfoxtec.Identity.UnitTest
{
    public class OidcDiscoveryTests
    {
        private const string DiscoveryUrl = "https://issuer.example/.well-known/openid-configuration";
        private const string KeysUrl = "https://issuer.example/keys";
        private const string Metadata = @"{""issuer"":""https://issuer.example"",""jwks_uri"":""https://issuer.example/keys""}";

        [Fact]
        public async Task SigningKeysAreCachedAndExplicitRefreshPicksUpRotatedKey()
        {
            using var http = new TestHttpClientFactory();
            http.EnqueueJson(Metadata);
            http.EnqueueJson(@"{""keys"":[{""kty"":""RSA"",""kid"":""first""}]}");
            http.EnqueueJson(@"{""keys"":[{""kty"":""RSA"",""kid"":""second""}]}");
            using var discovery = new OidcDiscoveryHandler(http, DiscoveryUrl);

            var first = await discovery.GetOidcDiscoveryKeysAsync();
            var cached = await discovery.GetOidcDiscoveryKeysAsync();
            var refreshed = await discovery.GetOidcDiscoveryKeysAsync(refreshCache: true);
            var afterRefresh = await discovery.GetOidcDiscoveryKeysAsync();

            Assert.Equal("first", Assert.Single(first.Keys).Kid);
            Assert.Equal("first", Assert.Single(cached.Keys).Kid);
            Assert.Equal("second", Assert.Single(refreshed.Keys).Kid);
            Assert.Equal("second", Assert.Single(afterRefresh.Keys).Kid);
            Assert.Equal(new[] { DiscoveryUrl, KeysUrl, KeysUrl }, http.Requests.Select(r => r.Url));
            Assert.All(http.Requests, r => Assert.Equal(HttpMethod.Get, r.Method));
        }

        [Fact]
        public async Task ExpiredMetadataAndKeysAreFetchedAgain()
        {
            using var http = new TestHttpClientFactory();
            http.EnqueueJson(Metadata);
            http.EnqueueJson(@"{""keys"":[{""kid"":""old""}]}");
            http.EnqueueJson(@"{""jwks_uri"":""https://issuer.example/new-keys""}");
            http.EnqueueJson(@"{""keys"":[{""kid"":""new""}]}");
            var discovery = new OidcDiscoveryHandlerService(http, DiscoveryUrl);

            Assert.Equal("old", Assert.Single((await discovery.GetOidcDiscoveryKeysAsync(expiresIn: -1)).Keys).Kid);
            Assert.Equal("new", Assert.Single((await discovery.GetOidcDiscoveryKeysAsync()).Keys).Kid);
            Assert.Equal(new[] { DiscoveryUrl, KeysUrl, DiscoveryUrl, "https://issuer.example/new-keys" }, http.Requests.Select(r => r.Url));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public async Task FailedDiscoveryOrKeyResponseCanBeRetried(bool failKeys)
        {
            using var http = new TestHttpClientFactory();
            if (failKeys) http.EnqueueJson(Metadata);
            http.EnqueueJson("{}", HttpStatusCode.ServiceUnavailable);
            if (!failKeys) http.EnqueueJson(Metadata);
            http.EnqueueJson(@"{""keys"":[{""kid"":""ready""}]}");
            using var discovery = new OidcDiscoveryHandler(http, DiscoveryUrl);

            var error = await Assert.ThrowsAsync<Exception>(() => discovery.GetOidcDiscoveryKeysAsync());
            Assert.Contains("ServiceUnavailable", error.Message);
            Assert.Contains(failKeys ? KeysUrl : DiscoveryUrl, error.Message);
            Assert.Equal("ready", Assert.Single((await discovery.GetOidcDiscoveryKeysAsync()).Keys).Kid);
        }
    }
}
