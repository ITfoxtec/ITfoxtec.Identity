using System;
using System.Net.Http;
using System.Text;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace ITfoxtec.Identity.UnitTest
{
    public class AuthorizationHeaderTests
    {
        [Fact]
        public void BasicCredentialsEncodeReservedCharactersBeforeJoiningIdAndSecret()
        {
            using var client = new HttpClient();
            client.SetAuthorizationHeaderClientCredentialBasic("client:id", "s +&:");

            var header = client.DefaultRequestHeaders.Authorization;
            Assert.Equal("Basic", header.Scheme);
            Assert.Equal("client%3Aid:s+%2B%26%3A", Encoding.ASCII.GetString(Convert.FromBase64String(header.Parameter)));

            var headers = new HeaderDictionary { ["Authorization"] = header.ToString() };
            Assert.Equal(("client:id", "s +&:"), headers.GetAuthorizationHeaderBasic());
            Assert.Null(headers.GetAuthorizationHeaderBearer());
        }

        [Fact]
        public void BearerTokenIsReadWithoutTreatingItAsBasicCredentials()
        {
            var headers = new HeaderDictionary { ["Authorization"] = "Bearer opaque-token" };
            Assert.Equal("opaque-token", headers.GetAuthorizationHeaderBearer());
            var (clientId, clientSecret) = headers.GetAuthorizationHeaderBasic();
            Assert.Null(clientId);
            Assert.Null(clientSecret);
        }
    }
}
