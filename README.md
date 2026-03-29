# mcpsai-auth — Java SDK for MCP Hub Authentication

A multi-module Java library that enables tenant applications to validate Keycloak JWTs from MCP Hub, resolve local users, and inject authentication context into Spring Boot and non-Spring Java applications.

## Quick Start (Spring Boot)

### 1. Add dependency

**Gradle (Kotlin DSL):**
```kotlin
implementation("in.aircwou.mcpsai:mcpsai-auth-spring-boot-starter:0.1.0")
```

**Maven:**
```xml
<dependency>
    <groupId>in.aircwou.mcpsai</groupId>
    <artifactId>mcpsai-auth-spring-boot-starter</artifactId>
    <version>0.1.0</version>
</dependency>
```

### 2. Configure properties

```yaml
# application.yml
mcpsai:
  auth:
    jwks-url: ${KEYCLOAK_JWKS_URL}   # e.g. https://auth.example.com/realms/mcp-hub/protocol/openid-connect/certs
    issuer: ${KEYCLOAK_ISSUER}       # e.g. https://auth.example.com/realms/mcp-hub
```

### 3. Implement user resolver

```java
@Bean
McpHubUserResolver<AppUser> mcpHubUserResolver(UserRepository repo) {
    return email -> repo.findByEmail(email);
}
```

**Done.** No changes to controllers, services, or existing security configuration required. Requests without a Bearer token pass through to your existing auth system unchanged.

## How It Works

1. **Token validation** — Verifies RS256 signature via cached JWKS keys, checks issuer/audience/expiry
2. **User resolution** — Looks up the JWT email claim in your database via the resolver you provide
3. **Auth context injection** — Populates Spring Security's `SecurityContextHolder` with the resolved user and mapped roles

## Modules

| Module | Description | Dependencies |
|--------|-------------|--------------|
| `mcpsai-auth-core` | Framework-agnostic token validation, user resolver interface, role mapping | nimbus-jose-jwt, slf4j-api |
| `mcpsai-auth-spring-boot-starter` | Auto-configuration, security filter, health indicator, metrics | core + Spring Boot 3.2+ |
| `mcpsai-auth-bom` | Bill of materials aligning all module versions | — |
| `mcpsai-auth-test` | Test token builder, test JWKS server, `@WithMcpHubUser` | core + nimbus-jose-jwt |

## Configuration Reference

| Property | Type | Default | Description |
|----------|------|---------|-------------|
| `mcpsai.auth.enabled` | boolean | `true` | Master switch |
| `mcpsai.auth.jwks-url` | String | — | **Required.** Keycloak JWKS endpoint |
| `mcpsai.auth.issuer` | String | — | **Required.** Expected JWT issuer (exact match) |
| `mcpsai.auth.audience` | String | `""` | Expected audience. Empty = skip validation |
| `mcpsai.auth.client-id` | String | `mcp-hub-mcp-server` | Client ID for `resource_access` role extraction |
| `mcpsai.auth.tenant-id-claim` | String | `tenant_id` | Custom claim path for tenant ID |
| `mcpsai.auth.jwks-cache-ttl` | long | `300` | JWKS cache TTL in seconds |
| `mcpsai.auth.clock-skew` | long | `30` | Clock skew tolerance in seconds |
| `mcpsai.auth.role-mappings` | Map | `{}` | Keycloak role name to local role name |
| `mcpsai.auth.filter-order` | int | `-100` | Security filter order |
| `mcpsai.auth.auto-provision` | boolean | `false` | Auto-create users on first access |

### Full application.yml example

```yaml
mcpsai:
  auth:
    enabled: true
    jwks-url: ${KEYCLOAK_JWKS_URL}
    issuer: ${KEYCLOAK_ISSUER}
    audience: ${KEYCLOAK_AUDIENCE:}        # empty = skip audience check
    client-id: mcp-hub-mcp-server
    tenant-id-claim: tenant_id
    jwks-cache-ttl: 300
    clock-skew: 30
    auto-provision: false
    role-mappings:
      mcp-user: ROLE_MCP_USER
      course-admin: ROLE_ADMIN
```

## Integration Patterns

### JPA User Resolution

```java
@Entity
public class AppUser implements McpHubUser {
    @Id @GeneratedValue private UUID id;
    @Column(unique = true) private String email;
    private String displayName;

    @Override public String getId() { return id.toString(); }
    @Override public String getEmail() { return email; }
    @Override public Map<String, Object> getAttributes() {
        return Map.of("displayName", displayName);
    }
}

@Bean
McpHubUserResolver<AppUser> mcpHubUserResolver(AppUserRepository repo) {
    return email -> repo.findByEmail(email);
}
```

### JDBC User Resolution

```java
@Bean
McpHubUserResolver<McpHubUser> mcpHubUserResolver(JdbcTemplate jdbc) {
    return email -> {
        try {
            return jdbc.queryForObject(
                "SELECT id, email FROM users WHERE email = ?",
                (rs, i) -> McpHubUser.of(rs.getString("id"), rs.getString("email")),
                email
            );
        } catch (EmptyResultDataAccessException e) {
            return Optional.empty();
        }
    };
}
```

### Role Mapping with @PreAuthorize

```yaml
mcpsai:
  auth:
    role-mappings:
      mcp-user: ROLE_MCP_USER
      mcp-admin: ROLE_ADMIN
```

```java
@PreAuthorize("hasAuthority('ROLE_ADMIN')")
@GetMapping("/api/admin/settings")
public Settings adminSettings() { ... }
```

### Auto-Provisioning

```java
@Bean
McpHubUserResolver<AppUser> mcpHubUserResolver(AppUserRepository repo) {
    return new McpHubUserResolver<>() {
        @Override
        public Optional<AppUser> resolveUser(String email) {
            return repo.findByEmail(email);
        }

        @Override
        public AppUser provisionUser(McpHubValidatedToken token) {
            AppUser user = new AppUser();
            user.setEmail(token.getEmail());
            user.setKeycloakSub(token.getSubject());
            return repo.save(user);
        }
    };
}
```

```yaml
mcpsai:
  auth:
    auto-provision: true
```

## Existing Spring Security Configuration

If you have your own `SecurityFilterChain`, add the MCP Hub filter:

```java
@Bean
SecurityFilterChain securityFilterChain(HttpSecurity http,
        McpHubAuthenticationFilter mcpHubFilter) throws Exception {
    return http
        .addFilterBefore(mcpHubFilter, UsernamePasswordAuthenticationFilter.class)
        // ... your existing configuration
        .build();
}
```

If you have no existing security configuration, the starter provides a default chain automatically.

## Testing

Add the test module:

```kotlin
testImplementation("in.aircwou.mcpsai:mcpsai-auth-test:0.1.0")
```

### Test Token Builder

```java
String token = McpHubTestTokenBuilder.builder()
    .email("alice@example.com")
    .realmRoles("mcp-user", "admin")
    .build();
```

### Test JWKS Server

```java
try (McpHubTestJwksServer server = new McpHubTestJwksServer().start()) {
    McpHubTokenValidator validator = McpHubAuthConfig
        .builder(server.getJwksUrl(), server.getIssuer())
        .build().buildValidator();
    // ... test with real JWT validation
}
```

### @WithMcpHubUser

```java
@Test
@WithMcpHubUser(email = "alice@example.com", roles = {"mcp-user", "admin"})
void protectedEndpointWorks() {
    // SecurityContext is pre-populated
}
```

## Non-Spring Applications

### Core Module (Framework-Agnostic)

```java
McpHubAuthConfig config = McpHubAuthConfig.builder(jwksUrl, issuer)
    .audience("my-audience")
    .build();

McpHubAuthPipeline<MyUser> pipeline = config.buildPipeline(myUserResolver);
McpHubAuthResult<MyUser> result = pipeline.authenticate(bearerToken);
```

### Quarkus

Use `quarkus-oidc` extension pointing to MCP Hub's issuer URL for JWT validation, then implement `SecurityIdentityAugmentor` for user resolution.

### Micronaut

Use `micronaut-security-jwt`, configure JWKS URL and issuer, then provide a custom `AuthenticationFetcher` for user resolution.

## Troubleshooting

| Symptom | Cause | Solution |
|---------|-------|----------|
| 401 on every request | Issuer mismatch | Check for trailing slash or HTTP vs HTTPS difference in `mcpsai.auth.issuer` |
| 403 despite user existing | Email case mismatch | Normalize email to lowercase in your resolver |
| SDK not activating | `enabled=false` or JWKS URL unreachable | Check properties and network connectivity |
| Existing auth broken | Filter ordering issue | Bearer-free requests pass through; check `filter-order` property |
| Roles not matching | Configuration error | Check `role-mappings` config, enable DEBUG logging for `in.aircwou.mcpsai.auth` |

## Error Handling

| Scenario | HTTP Status | Response Body |
|----------|-------------|---------------|
| No Bearer token | Pass-through | (handled by your existing auth) |
| Invalid/expired JWT | 401 | `{"error":"Invalid or expired token"}` |
| Valid JWT, user not found | 403 | `{"error":"User not found in tenant application"}` |
| Internal failure | 500 | `{"error":"Internal server error"}` |

Error responses never contain stack traces, class names, or database state.

## License

Apache License 2.0
