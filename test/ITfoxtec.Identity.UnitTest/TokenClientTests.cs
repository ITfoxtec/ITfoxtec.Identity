using System;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using ITfoxtec.Identity.Discovery;
using ITfoxtec.Identity.Helpers;
using ITfoxtec.Identity.Messages;
using ITfoxtec.Identity.Tokens;
using Microsoft.AspNetCore.WebUtilities;
using Xunit;

namespace ITfoxtec.Identity.UnitTest
{
    public class TokenClientTests
    {
        private const string DiscoveryUrl = "https://issuer.example/.well-known/openid-configuration";
        private const string TokenUrl = "https://issuer.example/token";
        private const string Metadata = @"{""token_endpoint"":""https://issuer.example/token""}";
        private const string TokenJson = @"{""access_token"":""issued-token"",""token_type"":""Bearer"",""expires_in"":300}";

        [Theory]
        [InlineData("read write")]
        [InlineData(null)]
        public async Task ClientCredentialsPostsTheGrantAndReturnsTheIssuedToken(string scope)
        {
            using var http = new TestHttpClientFactory();
            http.EnqueueJson(Metadata);
            http.EnqueueJson(TokenJson);
            using var discovery = new OidcDiscoveryHandler(http, DiscoveryUrl);
            var helper = new TokenHelper(http, discovery);

            var (token, expiresIn) = await helper.GetAccessTokenWithClientCredentialGrantAsync("client", "a+b & c", scope);

            Assert.Equal("issued-token", token);
            Assert.Equal(300, expiresIn);
            Assert.Equal(new[] { DiscoveryUrl, TokenUrl }, http.Requests.Select(r => r.Url));
            var request = http.Requests[1];
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal("application/x-www-form-urlencoded", request.MediaType);
            var form = QueryHelpers.ParseQuery(request.Body);
            Assert.Equal("client_credentials", Assert.Single(form["grant_type"]));
            Assert.Equal("client", Assert.Single(form["client_id"]));
            Assert.Equal("a+b & c", Assert.Single(form["client_secret"]));
            if (scope == null) Assert.False(form.ContainsKey("scope"));
            else Assert.Equal(scope, Assert.Single(form["scope"]));
        }

        [Theory]
        [InlineData("read")]
        [InlineData(null)]
        public async Task ClientAssertionIsSignedForTheDiscoveredTokenEndpoint(string scope)
        {
            using var certificate = await "CN=client".CreateSelfSignedCertificateAsync();
            using var http = new TestHttpClientFactory();
            http.EnqueueJson(Metadata);
            http.EnqueueJson(TokenJson);
            using var discovery = new OidcDiscoveryHandler(http, DiscoveryUrl);
            var helper = new TokenHelper(http, discovery);

            var (token, expiresIn) = await helper.GetAccessTokenWithAssertionClientCredentialGrantAsync(certificate,
                "client", scope: scope, clientAssertionExpiresIn: 45);

            Assert.Equal("issued-token", token);
            Assert.Equal(300, expiresIn);
            var request = http.Requests[1];
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal(TokenUrl, request.Url);
            var form = QueryHelpers.ParseQuery(request.Body);
            Assert.Equal("urn:ietf:params:oauth:client-assertion-type:jwt-bearer", Assert.Single(form["client_assertion_type"]));
            Assert.Equal("client_credentials", Assert.Single(form["grant_type"]));
            Assert.Equal("client", Assert.Single(form["client_id"]));
            if (scope == null) Assert.False(form.ContainsKey("scope"));
            else Assert.Equal(scope, Assert.Single(form["scope"]));
            Assert.False(form.ContainsKey("client_secret"));
            var assertion = Assert.Single(form["client_assertion"]);
            var (principal, _) = JwtHandler.ValidateToken(assertion, "client", new[] { certificate }, TokenUrl);
            Assert.Equal("client", principal.Identity.Name);
            Assert.True(Guid.TryParse(principal.FindFirst(JwtClaimTypes.JwtId)?.Value, out _));
            var jwt = JwtHandler.ReadToken(assertion);
            Assert.Equal(TimeSpan.FromSeconds(45), jwt.ValidTo - jwt.IssuedAt);
        }

        [Fact]
        public async Task TokenExchangeSendsSubjectAndClientCredentialsAndReturnsIssuedTokenType()
        {
            using var http = new TestHttpClientFactory();
            http.EnqueueJson(@"{""access_token"":""exchanged"",""issued_token_type"":""urn:ietf:params:oauth:token-type:access_token"",""token_type"":""Bearer""}");
            var helper = new TokenExecuteHelper(http);
            var request = new TokenExchangeRequest
            {
                SubjectToken = "subject-token",
                SubjectTokenType = IdentityConstants.TokenTypeIdentifiers.AccessToken,
                Audience = "billing"
            };
            request.Validate();

            var result = await helper.ExecuteTokenRequestWithClientCredentialGrantAsync<TokenExchangeRequest, TokenExchangeResponse>(
                "client", "secret", TokenUrl, request);

            var form = QueryHelpers.ParseQuery(Assert.Single(http.Requests).Body);
            Assert.Equal("urn:ietf:params:oauth:grant-type:token-exchange", Assert.Single(form["grant_type"]));
            Assert.Equal("subject-token", Assert.Single(form["subject_token"]));
            Assert.Equal("urn:ietf:params:oauth:token-type:access_token", Assert.Single(form["subject_token_type"]));
            Assert.Equal("billing", Assert.Single(form["audience"]));
            Assert.Equal("client", Assert.Single(form["client_id"]));
            Assert.Equal("secret", Assert.Single(form["client_secret"]));
            Assert.Equal("exchanged", result.AccessToken);
            Assert.Equal(IdentityConstants.TokenTypeIdentifiers.AccessToken, result.IssuedTokenType);
        }

        [Fact]
        public async Task AuthenticatingWithClientCredentialsPreservesAnExplicitRefreshTokenGrant()
        {
            using var http = new TestHttpClientFactory();
            http.EnqueueJson(TokenJson);
            var helper = new TokenExecuteHelper(http);
            var request = new TokenRequest { GrantType = "refresh_token", RefreshToken = "refresh-value" };

            await helper.ExecuteTokenRequestWithClientCredentialGrantAsync<TokenRequest, TokenResponse>("client", "secret", TokenUrl, request);

            var form = QueryHelpers.ParseQuery(Assert.Single(http.Requests).Body);
            Assert.Equal("refresh_token", Assert.Single(form["grant_type"]));
            Assert.Equal("refresh-value", Assert.Single(form["refresh_token"]));
        }

        [Fact]
        public async Task EndpointErrorsPreserveTheHttpStatusAndOAuthError()
        {
            using var http = new TestHttpClientFactory();
            http.EnqueueJson(@"{""error"":""invalid_client"",""error_description"":""Unknown client""}", HttpStatusCode.Unauthorized);
            var helper = new TokenExecuteHelper(http);
            var request = new TokenRequest { GrantType = IdentityConstants.GrantTypes.ClientCredentials };

            var error = await Assert.ThrowsAsync<ResponseException>(() =>
                helper.ExecuteTokenRequestWithClientCredentialGrantAsync<TokenRequest, TokenResponse>("client", "secret", TokenUrl, request));

            Assert.Contains("Unauthorized", error.Message);
            var cause = Assert.IsType<ResponseErrorException>(error.InnerException);
            Assert.Equal("invalid_client", cause.Error);
            Assert.Contains("Unknown client", cause.Message);
        }
    }
}
