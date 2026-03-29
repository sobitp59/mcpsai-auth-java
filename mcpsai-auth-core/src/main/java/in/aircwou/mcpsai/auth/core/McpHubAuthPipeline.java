package in.aircwou.mcpsai.auth.core;

import in.aircwou.mcpsai.auth.core.exception.AuthPipelineException;
import in.aircwou.mcpsai.auth.core.exception.McpHubAuthException;
import in.aircwou.mcpsai.auth.core.exception.UserResolutionException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Orchestrates the full authentication pipeline: validate token, resolve user, map roles.
 *
 * <p>Thread-safe if the provided {@link McpHubUserResolver} is thread-safe.</p>
 *
 * @param <T> the tenant's user type
 */
public final class McpHubAuthPipeline<T extends McpHubUser> {

    private static final Logger log = LoggerFactory.getLogger(McpHubAuthPipeline.class);

    private final McpHubTokenValidator validator;
    private final McpHubUserResolver<T> userResolver;
    private final McpHubRoleMapper roleMapper;
    private final boolean autoProvision;

    McpHubAuthPipeline(McpHubTokenValidator validator, McpHubUserResolver<T> userResolver,
                       McpHubRoleMapper roleMapper, boolean autoProvision) {
        this.validator = Objects.requireNonNull(validator, "validator");
        this.userResolver = Objects.requireNonNull(userResolver, "userResolver");
        this.roleMapper = Objects.requireNonNull(roleMapper, "roleMapper");
        this.autoProvision = autoProvision;
    }

    /**
     * Execute the full authentication pipeline.
     *
     * @param bearerToken the raw JWT string (without "Bearer " prefix)
     * @return the authentication result containing token, user, and roles
     * @throws McpHubAuthException if validation fails, user is not found, or an internal error occurs
     */
    public McpHubAuthResult<T> authenticate(String bearerToken) {
        try {
            // 1. Validate token
            McpHubValidatedToken token = validator.validate(bearerToken);

            // 2. Resolve user
            Optional<T> userOpt = userResolver.resolveUser(token.getEmail());

            // 3. Auto-provision if enabled and user not found
            if (userOpt.isEmpty() && autoProvision) {
                log.info("Auto-provisioning user: email={}", token.getEmail());
                T provisioned = userResolver.provisionUser(token);
                userOpt = Optional.of(provisioned);
            }

            // 4. Fail if user still not found
            if (userOpt.isEmpty()) {
                throw new UserResolutionException(
                        "No user found for email: " + token.getEmail());
            }

            // 5. Map roles
            List<String> mappedRoles = roleMapper.mapRoles(token);

            return new McpHubAuthResult<>(token, userOpt.get(), mappedRoles);

        } catch (McpHubAuthException e) {
            throw e;
        } catch (Exception e) {
            throw new AuthPipelineException(
                    "Unexpected error in auth pipeline: " + e.getMessage(), e);
        }
    }
}
