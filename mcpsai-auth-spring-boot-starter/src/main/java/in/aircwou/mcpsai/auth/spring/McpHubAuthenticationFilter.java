package in.aircwou.mcpsai.auth.spring;

import in.aircwou.mcpsai.auth.core.McpHubRoleMapper;
import in.aircwou.mcpsai.auth.core.McpHubTokenValidator;
import in.aircwou.mcpsai.auth.core.McpHubUser;
import in.aircwou.mcpsai.auth.core.McpHubUserResolver;
import in.aircwou.mcpsai.auth.core.McpHubValidatedToken;
import in.aircwou.mcpsai.auth.core.exception.TokenValidationException;
import in.aircwou.mcpsai.auth.core.exception.UserResolutionException;
import in.aircwou.mcpsai.auth.spring.metrics.McpHubAuthMetrics;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.Optional;

/**
 * Spring Security filter that validates MCP Hub Bearer tokens.
 *
 * <p><b>Graceful fallthrough:</b> If no Bearer token is present in the Authorization header,
 * this filter does nothing and passes the request to the next filter. This allows the
 * tenant's existing authentication (cookie-based, form login, etc.) to work unchanged.</p>
 *
 * <p><b>Error responses:</b> Generic JSON error bodies only. No stack traces, class names,
 * or internal details are ever exposed.</p>
 */
public class McpHubAuthenticationFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(McpHubAuthenticationFilter.class);

    private final McpHubTokenValidator validator;
    private final McpHubRoleMapper roleMapper;
    private final McpHubUserResolver<?> userResolver;
    private final boolean autoProvision;
    private final McpHubAuthMetrics metrics;

    public McpHubAuthenticationFilter(McpHubTokenValidator validator,
                                      McpHubRoleMapper roleMapper,
                                      McpHubUserResolver<?> userResolver,
                                      boolean autoProvision,
                                      McpHubAuthMetrics metrics) {
        this.validator = validator;
        this.roleMapper = roleMapper;
        this.userResolver = userResolver;
        this.autoProvision = autoProvision;
        this.metrics = metrics;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain)
            throws ServletException, IOException {

        // 1. Extract Bearer token — graceful fallthrough if absent
        String authHeader = request.getHeader("Authorization");
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }
        String rawToken = authHeader.substring(7).trim();
        if (rawToken.isEmpty()) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            // 2. Validate token
            long validationStart = System.nanoTime();
            McpHubValidatedToken token;
            try {
                token = validator.validate(rawToken);
            } catch (TokenValidationException e) {
                log.warn("MCP Hub token validation failed: {}", e.getInternalMessage());
                recordMetrics("invalid_token", validationStart, -1);
                writeJsonError(response, 401, "Invalid or expired token");
                return;
            }
            long validationNanos = System.nanoTime() - validationStart;

            log.debug("MCP Hub token validated: email={}, tenantId={}",
                    token.getEmail(), token.getTenantId());

            // 3. Resolve user
            long resolutionStart = System.nanoTime();
            Optional<? extends McpHubUser> userOpt = userResolver.resolveUser(token.getEmail());

            if (userOpt.isEmpty() && autoProvision) {
                log.info("MCP Hub auto-provisioning user: email={}", token.getEmail());
                try {
                    McpHubUser provisioned = userResolver.provisionUser(token);
                    userOpt = Optional.of(provisioned);
                } catch (UnsupportedOperationException e) {
                    log.warn("Auto-provision enabled but provisionUser() not implemented for email={}",
                            token.getEmail());
                }
            }
            long resolutionNanos = System.nanoTime() - resolutionStart;

            if (userOpt.isEmpty()) {
                log.warn("MCP Hub user not found: email={}, tenantId={}",
                        token.getEmail(), token.getTenantId());
                recordMetrics("user_not_found", validationNanos, resolutionNanos);
                writeJsonError(response, 403, "User not found in tenant application");
                return;
            }

            // 4. Map roles
            List<String> mappedRoles = roleMapper.mapRoles(token);

            // 5. Build and set authentication
            McpHubAuthenticationToken authentication =
                    new McpHubAuthenticationToken(token, userOpt.get(), mappedRoles);
            SecurityContextHolder.getContext().setAuthentication(authentication);

            recordMetrics("success", validationNanos, resolutionNanos);

            // 6. Continue filter chain
            try {
                filterChain.doFilter(request, response);
            } finally {
                // 7. ALWAYS clear security context to prevent thread-local pollution
                SecurityContextHolder.clearContext();
            }

        } catch (Exception e) {
            log.error("MCP Hub auth pipeline internal error", e);
            recordMetrics("error", -1, -1);
            writeJsonError(response, 500, "Internal server error");
        }
    }

    private void writeJsonError(HttpServletResponse response, int status, String message)
            throws IOException {
        response.setStatus(status);
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write("{\"error\":\"" + message + "\"}");
    }

    private void recordMetrics(String outcome, long validationNanos, long resolutionNanos) {
        if (metrics == null) return;
        metrics.recordOutcome(outcome);
        if (validationNanos >= 0) metrics.recordValidationTime(validationNanos);
        if (resolutionNanos >= 0) metrics.recordResolutionTime(resolutionNanos);
    }
}
