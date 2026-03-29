package in.aircwou.mcpsai.auth.spring;

import in.aircwou.mcpsai.auth.core.McpHubUser;
import in.aircwou.mcpsai.auth.core.McpHubValidatedToken;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.List;
import java.util.stream.Collectors;

/**
 * Spring Security authentication token carrying MCP Hub claims.
 *
 * <ul>
 *   <li>{@link #getPrincipal()} returns the resolved {@link McpHubUser}</li>
 *   <li>{@link #getAuthorities()} returns mapped roles as {@link SimpleGrantedAuthority}</li>
 *   <li>{@link #getValidatedToken()} returns the full {@link McpHubValidatedToken}</li>
 *   <li>{@link #getCredentials()} returns {@code null} (token is already validated)</li>
 *   <li>{@link #getName()} returns the user's email</li>
 * </ul>
 */
public class McpHubAuthenticationToken extends AbstractAuthenticationToken {

    private final McpHubValidatedToken validatedToken;
    private final McpHubUser user;

    public McpHubAuthenticationToken(McpHubValidatedToken validatedToken,
                                     McpHubUser user,
                                     List<String> roles) {
        super(roles.stream()
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toUnmodifiableList()));
        this.validatedToken = validatedToken;
        this.user = user;
        setAuthenticated(true);
    }

    @Override
    public Object getCredentials() {
        return null;
    }

    /**
     * Returns the resolved {@link McpHubUser}.
     */
    @Override
    public Object getPrincipal() {
        return user;
    }

    /** Returns the resolved user (typed convenience method). */
    public McpHubUser getMcpHubUser() {
        return user;
    }

    /** Returns the validated JWT with all extracted claims. */
    public McpHubValidatedToken getValidatedToken() {
        return validatedToken;
    }

    @Override
    public String getName() {
        return user.getEmail();
    }
}
