package in.aircwou.mcpsai.auth.test.spring;

import in.aircwou.mcpsai.auth.core.McpHubUser;
import in.aircwou.mcpsai.auth.core.McpHubValidatedToken;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.test.context.support.WithSecurityContextFactory;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Creates a SecurityContext for {@link WithMcpHubUser} annotated tests.
 *
 * <p>Produces an {@code AbstractAuthenticationToken} that carries a
 * {@link McpHubUser} as principal and a {@link McpHubValidatedToken} as details,
 * matching the contract of the real {@code McpHubAuthenticationToken} from the
 * Spring Boot starter module.</p>
 */
public class WithMcpHubUserSecurityContextFactory
        implements WithSecurityContextFactory<WithMcpHubUser> {

    @Override
    public SecurityContext createSecurityContext(WithMcpHubUser annotation) {
        McpHubUser user = McpHubUser.of(annotation.id(), annotation.email());

        McpHubValidatedToken token = McpHubValidatedToken.builder()
                .subject(annotation.subject())
                .email(annotation.email())
                .tenantId(annotation.tenantId())
                .platformRoles(Arrays.asList(annotation.roles()))
                .apiRoles(List.of())
                .expiry(Instant.now().plus(1, ChronoUnit.HOURS))
                .jti("test-jti")
                .rawToken("test-token")
                .build();

        List<SimpleGrantedAuthority> authorities = Arrays.stream(annotation.roles())
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toUnmodifiableList());

        AbstractAuthenticationToken authentication = new AbstractAuthenticationToken(authorities) {
            @Override
            public Object getCredentials() {
                return null;
            }

            @Override
            public Object getPrincipal() {
                return user;
            }

            @Override
            public String getName() {
                return user.getEmail();
            }
        };
        authentication.setAuthenticated(true);
        authentication.setDetails(token);

        SecurityContext ctx = SecurityContextHolder.createEmptyContext();
        ctx.setAuthentication(authentication);
        return ctx;
    }
}
