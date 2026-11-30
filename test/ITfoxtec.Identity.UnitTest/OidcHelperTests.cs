using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Security;
using System.Security.Claims;
using System.Threading.Tasks;
using ITfoxtec.Identity.Discovery;
using ITfoxtec.Identity.Helpers;
using ITfoxtec.Identity.Tokens;
using Xunit;

namespace ITfoxtec.Identity.UnitTest.Helpers
{
    public class OidcHelperTests
    {
        private const string DiscoveryUrl = "https://issuer.example/.well-known/openid-configuration";
        private const string UserInfoUrl = "https://issuer.example/userinfo";

        [Theory]
        [InlineData("different-access-token", "nonce")]
        [InlineData("access", "different-nonce")]
        public async Task MismatchedAccessTokenOrNonceIsRejectedBeforeCallingUserInfo(string accessToken, string nonce)
        {
            using var http = new TestHttpClientFactory();
            using var discovery = new OidcDiscoveryHandler(http, DiscoveryUrl);
            var helper = new OidcHelper(http, discovery);
            var idToken = await CreateIdToken();

            await Assert.ThrowsAsync<SecurityException>(() => helper.ValidateOidcWithUserInfoEndpoint(idToken, accessToken, nonce));
            Assert.Empty(http.Requests);
        }

        [Fact]
        public async Task MatchingTokensReturnTheSubjectAfterUserInfoAcceptsTheBearerToken()
        {
            using var http = new TestHttpClientFactory();
            http.EnqueueJson(@"{""userinfo_endpoint"":""https://issuer.example/userinfo""}");
            http.EnqueueJson(@"{""sub"":""user""}");
            using var discovery = new OidcDiscoveryHandler(http, DiscoveryUrl);
            var helper = new OidcHelper(http, discovery);

            var principal = await helper.ValidateOidcWithUserInfoEndpoint(await CreateIdToken(), "access", "nonce");

            Assert.Equal("user", principal.Identity.Name);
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

        private static async Task<string> CreateIdToken()
        {
            using var certificate = await "CN=issuer".CreateSelfSignedCertificateAsync();
            var claims = new[]
            {
                new Claim(JwtClaimTypes.Subject, "user"),
                new Claim(JwtClaimTypes.Nonce, "nonce"),
                new Claim(JwtClaimTypes.AtHash, "oFYf1knNtrqnhAVfBRuteQ")
            };
            return await JwtHandler.CreateToken(certificate, "issuer", new[] { "client" }, claims).ToJwtString();
        }

        [Theory]
        [InlineData("RS256", "oFYf1knNtrqnhAVfBRuteQ")]
        [InlineData("RS384", "SeGOaEgS6QNKbB7vkLM3y8nujeY4Ple3")]
        [InlineData("RS512", "kyd4-h3ZoV2sH212kLKbcOnCBajStKQ38Ae_bfT-PFI")]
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

        [Fact]
        public async Task ValidateOidcWithUserInfoEndpoint_ThrowsForNullIdToken()
        {
            var helper = new OidcHelper(httpClientFactory: null, oidcDiscoveryHandler: null);

            await Assert.ThrowsAsync<ArgumentNullException>(() =>
                helper.ValidateOidcWithUserInfoEndpoint(idToken: null, accessToken: "access-token"));
        }

        [Fact]
        public async Task ValidateOidcWithUserInfoEndpoint_ThrowsForNullAccessToken()
        {
            var helper = new OidcHelper(httpClientFactory: null, oidcDiscoveryHandler: null);

            await Assert.ThrowsAsync<ArgumentNullException>(() =>
                helper.ValidateOidcWithUserInfoEndpoint(idToken: "id-token", accessToken: null));
        }
    }
}
