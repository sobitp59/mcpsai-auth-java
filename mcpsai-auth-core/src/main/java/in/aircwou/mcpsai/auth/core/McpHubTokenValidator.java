package in.aircwou.mcpsai.auth.core;

import in.aircwou.mcpsai.auth.core.exception.TokenValidationException;

/**
 * Validates a raw JWT bearer token and returns structured claims.
 *
 * <p>Implementations must be thread-safe. The default implementation
 * ({@link DefaultMcpHubTokenValidator}) caches JWKS keys internally via
 * nimbus-jose-jwt's {@code RemoteJWKSet}.</p>
 *
 * @see DefaultMcpHubTokenValidator
 * @see McpHubAuthConfig#buildValidator()
 */
public interface McpHubTokenValidator {

    /**
     * Validate the given bearer token.
     *
     * @param rawToken the JWT string (without "Bearer " prefix)
     * @return validated token with extracted claims
     * @throws TokenValidationException if the token is invalid, expired,
     *         has wrong issuer, bad signature, or missing required claims
     */
    McpHubValidatedToken validate(String rawToken) throws TokenValidationException;
}
