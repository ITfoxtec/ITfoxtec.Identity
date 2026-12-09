using System;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;
using ITfoxtec.Identity.Models;
using Microsoft.AspNetCore.Authorization;
using Xunit;

namespace ITfoxtec.Identity.UnitTest
{
    public class AuthorizationPolicyTests
    {
        [Theory]
        [InlineData("profile read", true)]
        [InlineData("write", true)]
        [InlineData("readonly", false)]
        [InlineData("READ", false)]
        [InlineData(null, false)]
        public async Task RequireScopeMatchesAWholeScope(string scopes, bool expected)
        {
            var policy = new AuthorizationPolicyBuilder().RequireScope("read", "write").Build();

            Assert.Equal(expected, await IsAuthorised(policy, scopes));
        }

        [Theory]
        [InlineData("profile accounts", "auditor", true)]
        [InlineData("Accounts", "auditor", false)]
        [InlineData("accounts", "Auditor", false)]
        [InlineData("accounts", "editor", false)]
        [InlineData("accounts", null, false)]
        [InlineData("profile", "auditor", false)]
        [InlineData(null, "auditor", false)]
        [InlineData("accounts public", null, true)]
        public async Task RequireScopeAndRolesMatchesRoleWithinTheSameScope(string scopes, string role, bool expected)
        {
            var policy = new AuthorizationPolicyBuilder().RequireScopeAndRoles(
                new ScopeAndRoles { Scope = "accounts", Roles = new[] { "owner", "auditor" } },
                new ScopeAndRoles { Scope = "payments", Roles = new[] { "editor" } },
                new ScopeAndRoles { Scope = "public" }).Build();

            Assert.Equal(expected, await IsAuthorised(policy, scopes, role));
        }

        [Fact]
        public void EmptyPermissionListsAreRejected()
        {
            var policy = new AuthorizationPolicyBuilder();
            Assert.Throws<ArgumentNullException>("allowedScopes", () => policy.RequireScope());
            Assert.Throws<ArgumentNullException>("allowedScopeRolesList", () => policy.RequireScopeAndRoles());
        }

        private static async Task<bool> IsAuthorised(AuthorizationPolicy policy, string scopes, string role = null)
        {
            var claims = new List<Claim>();
            if (scopes != null) claims.Add(new Claim(JwtClaimTypes.Scope, scopes));
            if (role != null) claims.Add(new Claim(JwtClaimTypes.Role, role));
            var user = new ClaimsPrincipal(new ClaimsIdentity(claims, "test"));
            var context = new AuthorizationHandlerContext(policy.Requirements, user, null);
            var handler = Assert.IsAssignableFrom<IAuthorizationHandler>(Assert.Single(policy.Requirements));
            await handler.HandleAsync(context);
            return context.HasSucceeded;
        }
    }
}
