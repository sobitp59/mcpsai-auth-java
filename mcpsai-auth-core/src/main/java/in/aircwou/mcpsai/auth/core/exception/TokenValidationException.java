package in.aircwou.mcpsai.auth.core.exception;

/**
 * Thrown when JWT validation fails: bad signature, expired, wrong issuer/audience,
 * missing required claims, or unsupported algorithm.
 *
 * <p>Maps to HTTP 401.</p>
 */
public class TokenValidationException extends McpHubAuthException {

    private static final String PUBLIC_MESSAGE = "Invalid or expired token";
    private static final String ERROR_CODE = "INVALID_TOKEN";

    public TokenValidationException(String internalMessage) {
        super(401, ERROR_CODE, PUBLIC_MESSAGE, internalMessage);
    }

    public TokenValidationException(String internalMessage, Throwable cause) {
        super(401, ERROR_CODE, PUBLIC_MESSAGE, internalMessage, cause);
    }
}
