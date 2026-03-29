package in.aircwou.mcpsai.auth.core.exception;

/**
 * Thrown when a valid JWT is presented but the email claim does not resolve
 * to a local user in the tenant application.
 *
 * <p>Maps to HTTP 403.</p>
 */
public class UserResolutionException extends McpHubAuthException {

    private static final String PUBLIC_MESSAGE = "User not found in tenant application";
    private static final String ERROR_CODE = "USER_NOT_FOUND";

    public UserResolutionException(String internalMessage) {
        super(403, ERROR_CODE, PUBLIC_MESSAGE, internalMessage);
    }
}
