using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Threading.Tasks;
using ITfoxtec.Identity.Tokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ITfoxtec.Identity.NetStandardTest
{
    public class NetStandardCompatibilityTests
    {
        [Fact]
        public async Task NetStandardLibrarySignsAndValidatesATokenOnNetFramework()
        {
            var library = typeof(JwtHandler).Assembly;
            Assert.Equal(".NETStandard,Version=v2.0", library.GetCustomAttribute<TargetFrameworkAttribute>().FrameworkName);

            using (var rsa = RSA.Create())
            {
                rsa.KeySize = 2048;
                var signingKey = new RsaSecurityKey(rsa) { KeyId = "test-key" };
                var publicKey = new RsaSecurityKey(rsa.ExportParameters(false)) { KeyId = signingKey.KeyId };
                var token = JwtHandler.CreateToken(signingKey, "issuer", "api", new[] { new Claim("sub", "user") });
                var encoded = await token.ToJwtString();

                var (principal, _) = JwtHandler.ValidateToken(encoded, "issuer", new[] { publicKey }, "api");
                Assert.Equal("user", principal.Identity.Name);
                Assert.Throws<SecurityTokenInvalidAudienceException>(() =>
                    JwtHandler.ValidateToken(encoded, "issuer", new[] { publicKey }, "different-api"));
            }
        }
    }
}
