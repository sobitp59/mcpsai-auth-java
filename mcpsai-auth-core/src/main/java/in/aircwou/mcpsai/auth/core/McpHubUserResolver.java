package in.aircwou.mcpsai.auth.core;

import java.util.Optional;

/**
 * Tenant-implemented interface for resolving local users by email.
 *
 * <p>This is the primary integration point between the SDK and the tenant application.
 * Implementations must be thread-safe.</p>
 *
 * <p>Example using Spring Data JPA:</p>
 * <pre>{@code
 * @Bean
 * McpHubUserResolver<AppUser> mcpHubUserResolver(UserRepository repo) {
 *     return email -> repo.findByEmail(email);
 * }
 * }</pre>
 *
 * @param <T> the tenant's user type
 */
@FunctionalInterface
public interface McpHubUserResolver<T extends McpHubUser> {

    /**
     * Find a local user by email address.
     *
     * @param email the email from the validated JWT
     * @return the user, or empty if not found in the tenant database
     */
    Optional<T> resolveUser(String email);

    /**
     * Auto-provision a user from validated token claims. Called only when
     * {@link #resolveUser(String)} returns empty and auto-provisioning is enabled.
     *
     * <p>Default implementation throws {@link UnsupportedOperationException}.
     * Override this method to support lazy user provisioning.</p>
     *
     * @param token the validated JWT with all claims
     * @return the newly created user
     */
    default T provisionUser(McpHubValidatedToken token) {
        throw new UnsupportedOperationException(
                "User auto-provisioning not configured. Implement provisionUser() or "
                + "ensure the user exists in your database before MCP tool calls.");
    }
}
