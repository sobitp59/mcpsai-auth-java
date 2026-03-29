package in.aircwou.mcpsai.auth.core.exception;

/**
 * Base exception for all MCP Hub authentication errors.
 *
 * <p>{@link #getMessage()} returns only the {@linkplain #getPublicMessage() public message},
 * which is safe to include in HTTP response bodies. The {@linkplain #getInternalMessage()
 * internal message} contains diagnostic details for server-side logging and must never be
 * exposed to clients.</p>
 */
public abstract class McpHubAuthException extends RuntimeException {

    private final int statusCode;
    private final String errorCode;
    private final String publicMessage;
    private final String internalMessage;

    protected McpHubAuthException(int statusCode, String errorCode,
                                  String publicMessage, String internalMessage) {
        super(publicMessage);
        this.statusCode = statusCode;
        this.errorCode = errorCode;
        this.publicMessage = publicMessage;
        this.internalMessage = internalMessage;
    }

    protected McpHubAuthException(int statusCode, String errorCode,
                                  String publicMessage, String internalMessage, Throwable cause) {
        super(publicMessage, cause);
        this.statusCode = statusCode;
        this.errorCode = errorCode;
        this.publicMessage = publicMessage;
        this.internalMessage = internalMessage;
    }

    /** HTTP status code for this error (401, 403, or 500). */
    public int getStatusCode() {
        return statusCode;
    }

    /** Machine-readable error code (e.g. {@code INVALID_TOKEN}). */
    public String getErrorCode() {
        return errorCode;
    }

    /** Message safe to include in HTTP response bodies. */
    public String getPublicMessage() {
        return publicMessage;
    }

    /** Diagnostic message for server-side logging. Never expose to clients. */
    public String getInternalMessage() {
        return internalMessage;
    }
}
