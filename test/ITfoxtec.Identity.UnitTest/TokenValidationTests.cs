using System;
using System.Threading.Tasks;
using ITfoxtec.Identity.Messages;
using Xunit;

namespace ITfoxtec.Identity.UnitTest
{
    public class TokenValidationTests
    {
        [Theory]
        [InlineData(null, "GrantType")]
        [InlineData("authorization_code", "Code")]
        [InlineData("refresh_token", "RefreshToken")]
        [InlineData("client_credentials", "ClientId")]
        public void GrantsRequireTheirOwnCredential(string grant, string missingParameter)
        {
            var request = new TokenRequest { GrantType = grant };
            Assert.Throws<ArgumentNullException>(missingParameter, () => request.Validate(clientCredentialsRequireClientId: true));
        }

        [Theory]
        [InlineData("authorization_code", "code", null)]
        [InlineData("refresh_token", null, "refresh")]
        [InlineData("client_credentials", null, null)]
        public void ValidGrantAcceptsScopeAtTheLimitAndRejectsLongerScope(string grant, string code, string refreshToken)
        {
            var request = new TokenRequest
            {
                GrantType = grant, ClientId = "client", Code = code, RefreshToken = refreshToken,
                Scope = new string('s', IdentityConstants.MessageLength.ScopeMax)
            };
            request.Validate(clientCredentialsRequireClientId: true);

            request.Scope += "s";
            Assert.Throws<ArgumentException>("Scope at TokenRequest", () => request.Validate(clientCredentialsRequireClientId: true));
        }

        [Theory]
        [InlineData(false, null, null, "Bearer", "AccessToken")]
        [InlineData(false, "access", null, null, "TokenType")]
        [InlineData(true, "access", null, "Bearer", "IdToken")]
        public void TokenResponseRequiresFieldsForTheRequestedFlow(bool oidc, string accessToken, string idToken, string tokenType, string missingParameter)
        {
            var response = new TokenResponse { AccessToken = accessToken, IdToken = idToken, TokenType = tokenType };
            Assert.Throws<ArgumentNullException>(missingParameter, () => response.Validate(isOidc: oidc));
        }

        [Fact]
        public void TokenExchangeRejectsWrongGrantAndMissingIssuedTokenType()
        {
            var request = new TokenExchangeRequest
            {
                GrantType = "client_credentials", SubjectToken = "subject", SubjectTokenType = IdentityConstants.TokenTypeIdentifiers.AccessToken
            };
            Assert.Throws<ArgumentException>(() => request.Validate());

            var response = new TokenExchangeResponse { AccessToken = "token", TokenType = "Bearer" };
            Assert.Throws<ArgumentNullException>("IssuedTokenType", () => response.Validate());
        }

        [Fact]
        public void ImplicitFlowRequiresANonceAndAnIdToken()
        {
            var request = new AuthenticationRequest
            {
                ResponseType = "id_token", ClientId = "client", Scope = "openid", RedirectUri = "https://client.example/callback"
            };
            Assert.Throws<ArgumentNullException>("Nonce", () => request.Validate(isImplicitFlow: true));

            var response = new AuthenticationResponse { AccessToken = "access", TokenType = "Bearer" };
            Assert.Throws<ArgumentNullException>("IdToken", () => response.Validate(isImplicitFlow: true));
        }

        [Fact]
        public void AuthorisationErrorsPreserveTheErrorCodeAndDescription()
        {
            var response = new AuthorizationResponse { Error = "access_denied", ErrorDescription = "Consent declined" };
            var error = Assert.Throws<ResponseErrorException>(() => response.Validate());
            Assert.Equal("access_denied", error.Error);
            Assert.Contains("Consent declined", error.Message);
        }

        [Fact]
        public async Task PkceS256MatchesThePublishedVerifierAndChallenge()
        {
            var verifier = new CodeVerifierSecret { CodeVerifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" };
            verifier.Validate();
            var challenge = new CodeChallengeSecret
            {
                CodeChallenge = await verifier.CodeVerifier.Sha256HashBase64urlEncodedAsync(), CodeChallengeMethod = "S256"
            };
            challenge.Validate();

            Assert.Equal("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", challenge.ToDictionary()["code_challenge"]);
        }

        [Theory]
        [InlineData(42)]
        [InlineData(129)]
        public void PkceRejectsVerifierOutsideTheAllowedLength(int length)
        {
            var verifier = new CodeVerifierSecret { CodeVerifier = new string('v', length) };
            Assert.Throws<ArgumentException>("CodeVerifier at CodeVerifierSecret", () => verifier.Validate());
        }

        [Fact]
        public void FrontChannelLogoutRequiresIssuerAndSessionIdTogetherByDefault()
        {
            var request = new FrontChannelLogoutRequest { SessionId = "session" };
            Assert.Throws<ArgumentNullException>("Issuer", () => request.Validate());
            request.Validate(acceptEmptyIssuer: true);

            request.Issuer = "https://issuer.example";
            request.Validate();
            request.SessionId = null;
            Assert.Throws<ArgumentNullException>("SessionId", () => request.Validate());
        }
    }
}
