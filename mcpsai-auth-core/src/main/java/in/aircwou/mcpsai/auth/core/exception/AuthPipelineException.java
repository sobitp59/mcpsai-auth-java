package in.aircwou.mcpsai.auth.core.exception;

/**
 * Thrown when an unexpected internal error occurs in the authentication pipeline.
 *
 * <p>Maps to HTTP 500. The {@linkplain #getCause() cause} contains the original exception
 * for server-side logging.</p>
 */
public class AuthPipelineException extends McpHubAuthException {

    private static final String PUBLIC_MESSAGE = "Internal server error";
    private static final String ERROR_CODE = "INTERNAL_ERROR";

    public AuthPipelineException(String internalMessage, Throwable cause) {
        super(500, ERROR_CODE, PUBLIC_MESSAGE, internalMessage, cause);
    }
}
