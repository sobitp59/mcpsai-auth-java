package in.aircwou.mcpsai.auth.spring;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

/**
 * Auto-configuration for integrating MCP Hub filter into Spring Security.
 *
 * <p>Provides a default {@link SecurityFilterChain} that adds the MCP Hub filter
 * if the tenant has not defined their own. If the tenant has their own
 * {@code SecurityFilterChain}, they must add the filter manually:</p>
 *
 * <pre>{@code
 * @Bean
 * SecurityFilterChain mySecurityFilterChain(HttpSecurity http,
 *         McpHubAuthenticationFilter mcpHubFilter) throws Exception {
 *     return http
 *         .addFilterBefore(mcpHubFilter, UsernamePasswordAuthenticationFilter.class)
 *         // ... your existing config
 *         .build();
 * }
 * }</pre>
 */
@AutoConfiguration(after = McpHubAuthAutoConfiguration.class)
@ConditionalOnClass(SecurityFilterChain.class)
@ConditionalOnProperty(prefix = "mcpsai.auth", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnBean(McpHubAuthenticationFilter.class)
public class McpHubSecurityAutoConfiguration {

    /**
     * Default security filter chain that adds the MCP Hub filter.
     * Only created if no other SecurityFilterChain is defined.
     *
     * <p>Does NOT configure CSRF, CORS, session management, or path patterns.
     * Those belong to the tenant's own security configuration.</p>
     */
    @Bean
    @ConditionalOnMissingBean(SecurityFilterChain.class)
    public SecurityFilterChain mcpHubDefaultSecurityFilterChain(
            HttpSecurity http,
            McpHubAuthenticationFilter filter) throws Exception {
        http.addFilterBefore(filter, UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll());
        return http.build();
    }

    /**
     * Prevent Spring Boot from auto-registering the filter as a servlet filter
     * (which would cause it to run outside Spring Security's chain, leading to
     * duplicate execution).
     */
    @Bean
    public FilterRegistrationBean<McpHubAuthenticationFilter> mcpHubFilterRegistrationDisable(
            McpHubAuthenticationFilter filter) {
        FilterRegistrationBean<McpHubAuthenticationFilter> registration = new FilterRegistrationBean<>(filter);
        registration.setEnabled(false);
        return registration;
    }
}
