using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security;
using System.Threading.Tasks;
using ITfoxtec.Identity.Discovery;
using ITfoxtec.Identity.Helpers;
using Xunit;

namespace ITfoxtec.Identity.UnitTest.Helpers
{
    public class OidcHelperTests
    {
        private const string DiscoveryUrl = "https://issuer.example/.well-known/openid-configuration";
        private const string UserInfoUrl = "https://issuer.example/userinfo";

        [Fact]
        public async Task AcceptedBearerTokenIsSentOnlyToUserInfo()
        {
            using var http = new TestHttpClientFactory();
            http.EnqueueJson(@"{""userinfo_endpoint"":""https://issuer.example/userinfo""}");
            http.EnqueueJson(@"{""sub"":""user""}");
            using var discovery = new OidcDiscoveryHandler(http, DiscoveryUrl);
            var helper = new OidcHelper(http, discovery);

            await helper.ValidateAccessTokenWithUserInfoEndpoint("access");

            Assert.Equal(new[] { DiscoveryUrl, UserInfoUrl }, http.Requests.Select(r => r.Url));
            Assert.Null(http.Requests[0].Authorization);
            var request = http.Requests[1];
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal("Bearer", request.Authorization.Scheme, ignoreCase: true);
            Assert.Equal("access", request.Authorization.Parameter);
        }

        [Fact]
        public async Task RejectedBearerTokenRaisesUserInfoError()
        {
            using var http = new TestHttpClientFactory();
            http.EnqueueJson(@"{""userinfo_endpoint"":""https://issuer.example/userinfo""}");
            http.EnqueueJson("{}", HttpStatusCode.Unauthorized);
            using var discovery = new OidcDiscoveryHandler(http, DiscoveryUrl);
            var helper = new OidcHelper(http, discovery);

            var error = await Assert.ThrowsAsync<SecurityException>(() =>
                helper.ValidateAccessTokenWithUserInfoEndpoint("rejected"));
            Assert.Contains("Unauthorized", error.Message);
            Assert.Contains(UserInfoUrl, error.Message);
        }

        [Theory]
        [InlineData("RS256", "oFYf1knNtrqnhAVfBRuteQ")]
        [InlineData("PS256", "oFYf1knNtrqnhAVfBRuteQ")]
        [InlineData("ES256", "oFYf1knNtrqnhAVfBRuteQ")]
        [InlineData("RS384", "SeGOaEgS6QNKbB7vkLM3y8nujeY4Ple3")]
        [InlineData("PS384", "SeGOaEgS6QNKbB7vkLM3y8nujeY4Ple3")]
        [InlineData("ES384", "SeGOaEgS6QNKbB7vkLM3y8nujeY4Ple3")]
        [InlineData("RS512", "kyd4-h3ZoV2sH212kLKbcOnCBajStKQ38Ae_bfT-PFI")]
        [InlineData("PS512", "kyd4-h3ZoV2sH212kLKbcOnCBajStKQ38Ae_bfT-PFI")]
        [InlineData("ES512", "kyd4-h3ZoV2sH212kLKbcOnCBajStKQ38Ae_bfT-PFI")]
        public async Task LeftMostBase64urlEncodedHash_UsesLeftHalfOfSigningAlgorithmDigest(string algorithm, string expected)
        {
            Assert.Equal(expected, "access".LeftMostBase64urlEncodedHash(algorithm));
            Assert.Equal(expected, await "access".LeftMostBase64urlEncodedHashAsync(algorithm));
        }

        [Theory]
        [InlineData("none")]
        [InlineData("HS256")]
        [InlineData("rs384")]
        [InlineData(null)]
        public void LeftMostBase64urlEncodedHash_RejectsUnsupportedAlgorithm(string algorithm)
        {
            Assert.Throws<NotSupportedException>(() => "access".LeftMostBase64urlEncodedHash(algorithm));
        }
    }
}
