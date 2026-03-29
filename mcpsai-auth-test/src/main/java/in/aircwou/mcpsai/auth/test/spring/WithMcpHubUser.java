package in.aircwou.mcpsai.auth.test.spring;

import org.springframework.security.test.context.support.WithSecurityContext;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Annotation for Spring Security test slices that populates the SecurityContext
 * with a mock MCP Hub authentication token.
 *
 * <p>Usage:</p>
 * <pre>{@code
 * @Test
 * @WithMcpHubUser(email = "alice@example.com", roles = {"mcp-user", "admin"})
 * void testProtectedEndpoint() {
 *     // SecurityContext is pre-populated with McpHubAuthenticationToken
 * }
 * }</pre>
 */
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
@WithSecurityContext(factory = WithMcpHubUserSecurityContextFactory.class)
public @interface WithMcpHubUser {
    String email() default "test@example.com";
    String id() default "test-user-id";
    String subject() default "test-subject";
    String tenantId() default "test-tenant";
    String[] roles() default {"mcp-user"};
}
