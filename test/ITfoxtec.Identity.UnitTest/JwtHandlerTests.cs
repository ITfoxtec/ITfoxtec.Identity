using System;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;
using ITfoxtec.Identity.Tokens;
using MSTokens = Microsoft.IdentityModel.Tokens;
using Xunit;
using ITfoxtec.Identity.Models;
using Newtonsoft.Json.Linq;
using System.Collections.Generic;

namespace ITfoxtec.Identity.UnitTest
{
    public class JwtHandlerTests
    {
        [Theory]
        [InlineData("other-issuer", "api", 0, typeof(MSTokens.SecurityTokenInvalidIssuerException))]
        [InlineData("issuer", "other-api", 0, typeof(MSTokens.SecurityTokenInvalidAudienceException))]
        [InlineData("issuer", "api", -120, typeof(MSTokens.SecurityTokenExpiredException))]
        [InlineData("issuer", "api", 120, typeof(MSTokens.SecurityTokenNotYetValidException))]
        public async Task ValidateTokenRejectsWrongIssuerAudienceOrLifetime(string issuer, string audience, int issuedAtOffsetMinutes, Type error)
        {
            using var certificate = await "CN=issuer".CreateSelfSignedCertificateAsync();
            var token = JwtHandler.CreateToken(certificate, "issuer", new[] { "api" },
                new[] { new Claim("sub", "user") }, issuedAt: DateTimeOffset.UtcNow.AddMinutes(issuedAtOffsetMinutes));
            var encoded = await token.ToJwtString();

            Assert.Throws(error, () => JwtHandler.ValidateToken(encoded, issuer, new[] { certificate }, audience));
        }

        [Fact]
        public async Task ValidateTokenRequiresATrustedSigningKey()
        {
            using var signer = await "CN=signer".CreateSelfSignedCertificateAsync();
            using var other = await "CN=other".CreateSelfSignedCertificateAsync();
            var token = JwtHandler.CreateToken(signer, "issuer", new[] { "first-api", "second-api" },
                new[] { new Claim("sub", "user") });
            var encoded = await token.ToJwtString();

            var (principal, _) = JwtHandler.ValidateToken(encoded, "issuer", new[] { signer }, "second-api");
            Assert.Equal("user", principal.Identity.Name);
            Assert.Throws<MSTokens.SecurityTokenSignatureKeyNotFoundException>(() =>
                JwtHandler.ValidateToken(encoded, "issuer", new[] { other }, "second-api"));
        }

        [Fact]
        public async Task MSKidTest()
        {
            var testCertificate = await "CN=test1, O=Test".CreateSelfSignedCertificateAsync();
            var testKey = await testCertificate.ToMSJsonWebKeyAsync(true);

            Assert.Equal(testKey.X5t, testKey.Kid);
            Assert.Equal(testKey.X5t, testKey.KeyId);
        }

        [Fact]
        public async Task FTKidTest()
        {
            var testCertificate = await "CN=test1, O=Test".CreateSelfSignedCertificateAsync();
            var testKey = await testCertificate.ToFTJsonWebKeyAsync(true);

            Assert.Equal(testKey.X5t, testKey.Kid);
        }

        [Fact]
        public async Task MSCreateTest()
        {
            var testCertificate = await "CN=test1, O=Test".CreateSelfSignedCertificateAsync();
            var testKey = await testCertificate.ToMSJsonWebKeyAsync(true);

            var token = JwtHandler.CreateToken(testKey, "test-issuer", new[] { "test-aud" }, new[] { new Claim("sub", "test-user") }, typ: IdentityConstants.JwtHeaders.MediaTypes.AtJwt);
            var tokenString = await token.ToJwtString();

            Assert.NotNull(tokenString);
        }

        [Fact]
        public async Task FTCreateTest()
        {
            var testCertificate = await "CN=test1, O=Test".CreateSelfSignedCertificateAsync();
            var testKey = await testCertificate.ToFTJsonWebKeyAsync(true);

            var token = JwtHandler.CreateToken(testKey, "test-issuer", new[] { "test-aud" }, new[] { new Claim("sub", "test-user") });
            var tokenString = await token.ToJwtString();

            Assert.NotNull(tokenString);
        }

        [Theory]
        [InlineData("1730000000", ClaimValueTypes.String, 1730000000d)]
        [InlineData("1730000000", ClaimValueTypes.Integer32, 1730000000d)]
        [InlineData("1730000000", ClaimValueTypes.Integer64, 1730000000d)]
        [InlineData("1730000000", ClaimValueTypes.Double, 1730000000d)]
        [InlineData("1730000000.5", ClaimValueTypes.Double, 1730000000.5)]
        [InlineData("1730000000.5", ClaimValueTypes.String, 1730000000.5)]
        [InlineData("1730000000.5", ClaimValueTypes.Integer64, 1730000000.5)]
        [InlineData("1.7300000005e9", ClaimValueTypes.String, 1730000000.5)]
        public async Task CreateTokenUsesDoubleForAuthTime(string authTime, string valueType, double expected)
        {
            using var certificate = await "CN=issuer".CreateSelfSignedCertificateAsync();
            var token = JwtHandler.CreateToken(certificate, "issuer", new[] { "client" }, new[]
            {
                new Claim(JwtClaimTypes.Subject, "user"),
                new Claim(JwtClaimTypes.AuthTime, authTime, valueType)
            });

            Assert.Equal(ClaimValueTypes.Double, token.Claims.Single(c => c.Type == JwtClaimTypes.AuthTime).ValueType);
            Assert.Equal(expected, Assert.IsType<double>(token.Payload[JwtClaimTypes.AuthTime]));

            var encoded = await token.ToJwtString();
            var (principal, _) = JwtHandler.ValidateToken(encoded, "issuer", new[] { certificate }, "client");
            var payload = JObject.Parse(MSTokens.Base64UrlEncoder.Decode(JwtHandler.ReadToken(encoded).RawPayload));
            var issued = payload[JwtClaimTypes.AuthTime];
            Assert.Equal(expected == Math.Truncate(expected) ? JTokenType.Integer : JTokenType.Float, issued.Type);
            Assert.Equal(expected, issued.Value<double>());
            Assert.Equal(expected, double.Parse(principal.FindFirst(JwtClaimTypes.AuthTime).Value, System.Globalization.CultureInfo.InvariantCulture));
        }

        [Fact]
        public async Task CreateTokenIssuesAmrAsArrayTest()
        {
            var testCertificate = await "CN=test1, O=Test".CreateSelfSignedCertificateAsync();
            var testKey = await testCertificate.ToFTJsonWebKeyAsync(true);

            var token = JwtHandler.CreateToken(testKey, "test-issuer", new[] { "test-aud" }, new[]
            {
                new Claim(JwtClaimTypes.Subject, "test-user"),
                new Claim(JwtClaimTypes.Amr, "pwd")
            });
            var tokenString = await token.ToJwtString();

            var payload = JObject.Parse(MSTokens.Base64UrlEncoder.Decode(tokenString.Split('.')[1]));
            var amrClaim = payload[JwtClaimTypes.Amr];

            Assert.NotNull(amrClaim);
            Assert.Equal(JTokenType.Array, amrClaim.Type);
            Assert.Equal(new[] { "pwd" }, amrClaim.Values<string>());
        }

        [Fact]
        public async Task MSCreateAndValidateTest()
        {
            var testCertificate = await "CN=test1, O=Test".CreateSelfSignedCertificateAsync();
            var testKey = await testCertificate.ToMSJsonWebKeyAsync(true);

            var issuer = "test-issuer";
            var audience = "test-aud";
            var token = JwtHandler.CreateToken(testKey, issuer, new[] { audience }, new[] { new Claim("sub", "test-user") });
            var tokenString = await token.ToJwtString();

            (ClaimsPrincipal claimsPrincipal, MSTokens.SecurityToken securityToken) = JwtHandler.ValidateToken(tokenString, issuer, new[] { testKey }, audience: audience);

            Assert.True(claimsPrincipal?.Claims?.Count() > 1);
            Assert.NotNull(securityToken);
        }

        [Fact]
        public async Task FTCreateAndValidateTest()
        {
            var testCertificate = await "CN=test1, O=Test".CreateSelfSignedCertificateAsync();
            var testKey = await testCertificate.ToFTJsonWebKeyAsync(true);

            var issuer = "test-issuer";
            var audience = "test-aud";
            var token = JwtHandler.CreateToken(testKey, issuer, new[] { audience }, new[] { new Claim("sub", "test-user") });
            var tokenString = await token.ToJwtString();

            (ClaimsPrincipal claimsPrincipal, MSTokens.SecurityToken securityToken) = JwtHandler.ValidateToken(tokenString, issuer, new[] { testKey }, audience: audience);

            Assert.True(claimsPrincipal?.Claims?.Count() > 1);
            Assert.NotNull(securityToken);
        }

        [Fact]
        public async Task MSCreateAndNotValidateTest()
        {
            var testCertificate = await "CN=test1, O=Test".CreateSelfSignedCertificateAsync();
            var testKey = await testCertificate.ToMSJsonWebKeyAsync(true);

            var issuer = "test-issuer";
            var audience = "test-aud";
            var token = JwtHandler.CreateToken(testKey, issuer, new[] { audience }, new[] { new Claim("sub", "test-user") });
            var tokenString = await token.ToJwtString();

            var claimsPrincipal = JwtHandler.ReadTokenClaims(tokenString);

            Assert.True(claimsPrincipal?.Claims?.Count() > 1);
        }

        [Fact]
        public async Task FTCreateAndNotValidateTest()
        {
            var testCertificate = await "CN=test1, O=Test".CreateSelfSignedCertificateAsync();
            var testKey = await testCertificate.ToFTJsonWebKeyAsync(true);

            var issuer = "test-issuer";
            var audience = "test-aud";
            var token = JwtHandler.CreateToken(testKey, issuer, new[] { audience }, new[] { new Claim("sub", "test-user") });
            var tokenString = await token.ToJwtString();

            var claimsPrincipal = JwtHandler.ReadTokenClaims(tokenString);

            Assert.True(claimsPrincipal?.Claims?.Count() > 1);
        }

        [Fact]
        public async Task MSCreateAndOidcDiscoveryValidateTest()
        {
            var testCertificate = await "CN=test1, O=Test".CreateSelfSignedCertificateAsync();
            var testKey = await testCertificate.ToMSJsonWebKeyAsync(true);

            var issuer = "test-issuer";
            var audience = "test-aud";
            var token = JwtHandler.CreateToken(testKey, issuer, new[] { audience }, new[] { new Claim("sub", "test-user") });
            var tokenString = await token.ToJwtString();

            var jsonWebKeySetAsJson = GetOidcDiscoveryJsonWebKeySet(testKey.ToFTJsonWebKey());
            var jsonWebKeySet = jsonWebKeySetAsJson.ToObject<JsonWebKeySet>();
            (ClaimsPrincipal claimsPrincipal, MSTokens.SecurityToken securityToken) = JwtHandler.ValidateToken(tokenString, issuer, jsonWebKeySet.Keys.ToMSJsonWebKeys(), audience: audience);

            Assert.True(claimsPrincipal?.Claims?.Count() > 1);
            Assert.NotNull(securityToken);
        }

        [Fact]
        public async Task FTCreateAndOidcDiscoveryValidateTest()
        {
            var testCertificate = await "CN=test1, O=Test".CreateSelfSignedCertificateAsync();
            var testKey = await testCertificate.ToFTJsonWebKeyAsync(true);

            var issuer = "test-issuer";
            var audience = "test-aud";
            var token = JwtHandler.CreateToken(testKey, issuer, new[] { audience }, new[] { new Claim("sub", "test-user") });
            var tokenString = await token.ToJwtString();

            var jsonWebKeySetAsJson = GetOidcDiscoveryJsonWebKeySet(testKey);
            var jsonWebKeySet = jsonWebKeySetAsJson.ToObject<JsonWebKeySet>();
            (ClaimsPrincipal claimsPrincipal, MSTokens.SecurityToken securityToken) = JwtHandler.ValidateToken(tokenString, issuer, jsonWebKeySet.Keys.ToMSJsonWebKeys(), audience: audience);

            Assert.True(claimsPrincipal?.Claims?.Count() > 1);
            Assert.NotNull(securityToken);
        }

        private string GetOidcDiscoveryJsonWebKeySet(JsonWebKey testKey)
        {
            var jonWebKeySet = new JsonWebKeySet() { Keys = new List<JsonWebKey>() };
            jonWebKeySet.Keys.Add(testKey.GetPublicKey());

            return jonWebKeySet.ToJsonIndented();
        }
    }
}
