package in.aircwou.mcpsai.auth.spring;

import in.aircwou.mcpsai.auth.core.McpHubUser;
import in.aircwou.mcpsai.auth.core.McpHubUserResolver;
import in.aircwou.mcpsai.auth.test.McpHubTestJwksServer;
import in.aircwou.mcpsai.auth.test.McpHubTestTokenBuilder;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Bean;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Optional;

import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
class McpHubAuthenticationFilterTest {

    private static McpHubTestJwksServer jwksServer;

    @BeforeAll
    static void startServer() throws Exception {
        jwksServer = new McpHubTestJwksServer().start();
        System.setProperty("test.jwks.url", jwksServer.getJwksUrl());
        System.setProperty("test.issuer", "http://localhost:" + jwksServer.getPort() + "/realms/mcp-hub");
    }

    @AfterAll
    static void stopServer() {
        if (jwksServer != null) jwksServer.close();
        System.clearProperty("test.jwks.url");
        System.clearProperty("test.issuer");
    }

    @Autowired
    private MockMvc mockMvc;

    @Test
    void validBearerTokenReturns200() throws Exception {
        String token = McpHubTestTokenBuilder.builder()
                .email("alice@example.com")
                .issuer("http://localhost:" + jwksServer.getPort() + "/realms/mcp-hub")
                .realmRoles("mcp-user")
                .build();

        mockMvc.perform(get("/api/me")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email", is("alice@example.com")));
    }

    @Test
    void noBearerTokenFallsThrough() throws Exception {
        // No Authorization header — filter does nothing, request reaches controller
        // with no authentication. The default chain permits all, so 200 is returned
        // but with no principal.
        mockMvc.perform(get("/api/public"))
                .andExpect(status().isOk());
    }

    @Test
    void invalidTokenReturns401() throws Exception {
        mockMvc.perform(get("/api/me")
                        .header("Authorization", "Bearer invalid.jwt.token"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error", is("Invalid or expired token")));
    }

    @Test
    void expiredTokenReturns401() throws Exception {
        String token = McpHubTestTokenBuilder.builder()
                .email("alice@example.com")
                .issuer("http://localhost:" + jwksServer.getPort() + "/realms/mcp-hub")
                .expired()
                .build();

        mockMvc.perform(get("/api/me")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error", is("Invalid or expired token")));
    }

    @Test
    void validTokenUnknownUserReturns403() throws Exception {
        String token = McpHubTestTokenBuilder.builder()
                .email("unknown@example.com")
                .issuer("http://localhost:" + jwksServer.getPort() + "/realms/mcp-hub")
                .build();

        mockMvc.perform(get("/api/me")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error", is("User not found in tenant application")));
    }

    @Test
    void errorBodiesAreGenericNoInternals() throws Exception {
        mockMvc.perform(get("/api/me")
                        .header("Authorization", "Bearer not.a.jwt"))
                .andExpect(status().isUnauthorized())
                .andExpect(result -> {
                    String body = result.getResponse().getContentAsString();
                    // Must not contain class names, stack traces, or internal details
                    org.assertj.core.api.Assertions.assertThat(body)
                            .doesNotContain("Exception")
                            .doesNotContain("in.aircwou.mcpsai")
                            .doesNotContain("java.lang")
                            .doesNotContain("Caused by");
                });
    }

    /**
     * Test application with a user resolver that only knows "alice@example.com".
     */
    @SpringBootApplication
    static class TestApp {

        @Bean
        McpHubUserResolver<McpHubUser> userResolver() {
            return email -> {
                if ("alice@example.com".equals(email)) {
                    return Optional.of(McpHubUser.of("user-1", email));
                }
                return Optional.empty();
            };
        }

        @RestController
        static class TestController {

            @GetMapping("/api/me")
            public Map<String, Object> me(@AuthenticationPrincipal McpHubUser user) {
                if (user == null) {
                    return Map.of("authenticated", false);
                }
                return Map.of("email", user.getEmail(), "id", user.getId());
            }

            @GetMapping("/api/public")
            public Map<String, String> publicEndpoint() {
                return Map.of("status", "ok");
            }
        }
    }
}
