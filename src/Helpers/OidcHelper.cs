using ITfoxtec.Identity.Discovery;
using System.Linq;
using System.Net.Http;
using System.Security;
using System.Threading.Tasks;

namespace ITfoxtec.Identity.Helpers
{
    public class OidcHelper
    {
        private readonly IHttpClientFactory httpClientFactory;
        private readonly OidcDiscoveryHandler oidcDiscoveryHandler;

        /// <summary>
        /// Constructor.
        /// </summary>
        public OidcHelper(IHttpClientFactory httpClientFactory, OidcDiscoveryHandler oidcDiscoveryHandler)
        {
            this.httpClientFactory = httpClientFactory;
            this.oidcDiscoveryHandler = oidcDiscoveryHandler;
        }

        public async Task ValidateAccessTokenWithUserInfoEndpoint(string accessToken)
        {
            var userInfoEndpoint = (await oidcDiscoveryHandler.GetOidcDiscoveryAsync()).UserInfoEndpoint;

            var client = httpClientFactory.CreateClient();
            client.SetAuthorizationHeaderBearer(accessToken);
            using (var response = await client.GetAsync(userInfoEndpoint))
            {
                if (response.IsSuccessStatusCode)
                {
                    return;
                }
                else
                {
                    var wwwAuthenticateError = string.Empty;
                    if (response.Headers?.WwwAuthenticate?.Count() > 0)
                    {
                        wwwAuthenticateError = $", WWWAuthenticateError '{string.Join(", ", response.Headers.WwwAuthenticate)}'";
                    }

                    throw new SecurityException($"User Info endpoint error. URL '{userInfoEndpoint}', StatusCode '{response.StatusCode}'{wwwAuthenticateError}.");
                }
            }
        }

    }
}
