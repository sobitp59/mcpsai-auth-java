package in.aircwou.mcpsai.auth.core;

import java.util.List;
import java.util.Objects;

/**
 * The result of a successful authentication pipeline execution: validated token,
 * resolved local user, and mapped roles.
 *
 * @param <T> the tenant's user type
 */
public final class McpHubAuthResult<T extends McpHubUser> {

    private final McpHubValidatedToken token;
    private final T user;
    private final List<String> mappedRoles;

    public McpHubAuthResult(McpHubValidatedToken token, T user, List<String> mappedRoles) {
        this.token = Objects.requireNonNull(token, "token");
        this.user = Objects.requireNonNull(user, "user");
        this.mappedRoles = List.copyOf(mappedRoles);
    }

    /** The validated JWT with all extracted claims. */
    public McpHubValidatedToken getToken() {
        return token;
    }

    /** The resolved local user. */
    public T getUser() {
        return user;
    }

    /** Roles after mapping (Keycloak role names translated to local equivalents). */
    public List<String> getMappedRoles() {
        return mappedRoles;
    }

    @Override
    public String toString() {
        return "McpHubAuthResult{user=" + user.getEmail() + ", roles=" + mappedRoles + "}";
    }
}
