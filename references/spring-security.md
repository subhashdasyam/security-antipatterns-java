# Spring Security Patterns

**Framework:** Spring Security 6.x / Spring Boot 3.x
**OWASP:** A01:2025 Broken Access Control, A02:2025 Security Misconfiguration

## CSRF Protection

### BAD - Disabling CSRF Without Understanding

```java
// VULNERABLE: Blanket CSRF disable
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.csrf(csrf -> csrf.disable());  // Disabled for all endpoints!
    return http.build();
}

// VULNERABLE: Disable because "API doesn't need it"
@Bean
public SecurityFilterChain apiFilterChain(HttpSecurity http) throws Exception {
    http
        .securityMatcher("/api/**")
        .csrf(csrf -> csrf.disable())  // APIs with cookies still need CSRF!
        .authorizeHttpRequests(auth -> auth.anyRequest().authenticated());
    return http.build();
}
```

### GOOD - Proper CSRF Configuration

```java
// SAFE: Keep CSRF enabled for browser-facing endpoints
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http
        .csrf(csrf -> csrf
            .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
            .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler())
        )
        .authorizeHttpRequests(auth -> auth
            .requestMatchers("/api/public/**").permitAll()
            .anyRequest().authenticated()
        );
    return http.build();
}

// SAFE: Disable CSRF only for stateless API with bearer tokens
@Bean
@Order(1)
public SecurityFilterChain apiFilterChain(HttpSecurity http) throws Exception {
    http
        .securityMatcher("/api/**")
        .csrf(csrf -> csrf.disable())  // OK: Using bearer tokens, not cookies
        .sessionManagement(session ->
            session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
        )
        .oauth2ResourceServer(oauth2 -> oauth2.jwt(Customizer.withDefaults()));
    return http.build();
}

// SAFE: CSRF token in forms (Thymeleaf auto-includes)
// In Thymeleaf template:
// <form th:action="@{/submit}" method="post">
//     <!-- CSRF token automatically added -->
// </form>

// SAFE: Include CSRF token in AJAX requests
// JavaScript:
// const token = document.querySelector('meta[name="_csrf"]').content;
// const header = document.querySelector('meta[name="_csrf_header"]').content;
// fetch('/api/data', {
//     method: 'POST',
//     headers: { [header]: token }
// });
```

## CORS Configuration

### BAD - Overly Permissive CORS

```java
// VULNERABLE: Allow all origins
@Bean
public CorsConfigurationSource corsConfigurationSource() {
    CorsConfiguration config = new CorsConfiguration();
    config.addAllowedOrigin("*");  // Any website can make requests!
    config.addAllowedMethod("*");
    config.addAllowedHeader("*");
    return new UrlBasedCorsConfigurationSource() {{
        registerCorsConfiguration("/**", config);
    }};
}

// VULNERABLE: Allow credentials with wildcard origin
config.addAllowedOriginPattern("*");
config.setAllowCredentials(true);  // Dangerous combination!

// VULNERABLE: Reflecting Origin header
@GetMapping("/api/data")
public ResponseEntity<?> getData(HttpServletRequest request) {
    String origin = request.getHeader("Origin");
    return ResponseEntity.ok()
        .header("Access-Control-Allow-Origin", origin)  // Reflects any origin!
        .body(data);
}
```

### GOOD - Secure CORS Configuration

```java
// SAFE: Explicit allowed origins
@Bean
public CorsConfigurationSource corsConfigurationSource() {
    CorsConfiguration config = new CorsConfiguration();
    config.setAllowedOrigins(List.of(
        "https://myapp.com",
        "https://admin.myapp.com"
    ));
    config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE"));
    config.setAllowedHeaders(List.of("Authorization", "Content-Type"));
    config.setAllowCredentials(true);
    config.setMaxAge(3600L);

    UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
    source.registerCorsConfiguration("/api/**", config);
    return source;
}

// SAFE: Different CORS for different paths
@Bean
public CorsConfigurationSource corsConfigurationSource() {
    UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();

    // Public API - no credentials
    CorsConfiguration publicConfig = new CorsConfiguration();
    publicConfig.addAllowedOrigin("*");
    publicConfig.addAllowedMethod("GET");
    source.registerCorsConfiguration("/api/public/**", publicConfig);

    // Private API - specific origins with credentials
    CorsConfiguration privateConfig = new CorsConfiguration();
    privateConfig.setAllowedOrigins(List.of("https://myapp.com"));
    privateConfig.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE"));
    privateConfig.setAllowCredentials(true);
    source.registerCorsConfiguration("/api/private/**", privateConfig);

    return source;
}

// SAFE: Enable CORS in security config
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.cors(cors -> cors.configurationSource(corsConfigurationSource()));
    return http.build();
}
```

## Authorization Configuration

### BAD - Insecure Authorization

```java
// VULNERABLE: permitAll on sensitive endpoints
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(auth -> auth
        .requestMatchers("/admin/**").permitAll()  // Admin open to all!
        .anyRequest().authenticated()
    );
    return http.build();
}

// VULNERABLE: Order matters - first match wins
http.authorizeHttpRequests(auth -> auth
    .anyRequest().permitAll()  // This matches everything first!
    .requestMatchers("/admin/**").hasRole("ADMIN")
);

// VULNERABLE: Missing security on new endpoints
// Added /api/v2/** but forgot to secure it
http.authorizeHttpRequests(auth -> auth
    .requestMatchers("/api/v1/**").authenticated()
    // /api/v2/** falls through to default (may be permitAll)
);
```

### GOOD - Secure Authorization

```java
// SAFE: Explicit rules, deny by default
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(auth -> auth
        // Public endpoints first
        .requestMatchers("/", "/health", "/public/**").permitAll()
        .requestMatchers("/login", "/register").permitAll()

        // Role-based access
        .requestMatchers("/admin/**").hasRole("ADMIN")
        .requestMatchers("/api/admin/**").hasRole("ADMIN")
        .requestMatchers(HttpMethod.DELETE, "/api/**").hasRole("ADMIN")

        // Authenticated access
        .requestMatchers("/api/**").authenticated()
        .requestMatchers("/user/**").authenticated()

        // Deny everything else (defense in depth)
        .anyRequest().denyAll()
    );
    return http.build();
}

// SAFE: Method-level security for fine-grained control
@Configuration
@EnableMethodSecurity(prePostEnabled = true)
public class MethodSecurityConfig { }

@Service
public class DocumentService {
    @PreAuthorize("hasRole('ADMIN') or @documentSecurity.isOwner(#id, authentication)")
    public Document getDocument(Long id) {
        return documentRepository.findById(id).orElseThrow();
    }

    @PreAuthorize("hasRole('ADMIN')")
    public void deleteDocument(Long id) {
        documentRepository.deleteById(id);
    }
}
```

## Spring Boot Actuator Security

### BAD - Exposed Actuators

```java
// VULNERABLE: All actuators exposed without auth
management.endpoints.web.exposure.include=*
management.endpoint.env.show-values=always  # Exposes secrets!

// VULNERABLE: Actuators on same port as application
management.server.port=8080  # Same as app port
management.endpoints.web.exposure.include=health,info,env,heapdump

// VULNERABLE: No security on actuator endpoints
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(auth -> auth
        .anyRequest().permitAll()  // Includes actuators!
    );
    return http.build();
}
```

### GOOD - Secure Actuator Configuration

```java
// SAFE: Minimal actuator exposure in production
# application-prod.properties
management.endpoints.web.exposure.include=health,info
management.endpoint.health.show-details=when-authorized
management.endpoint.env.enabled=false
management.endpoint.heapdump.enabled=false

// SAFE: Separate port for actuators (internal network only)
management.server.port=8081
management.server.address=127.0.0.1  # Only localhost

// SAFE: Secure actuator endpoints
@Bean
@Order(1)
public SecurityFilterChain actuatorFilterChain(HttpSecurity http) throws Exception {
    http
        .securityMatcher(EndpointRequest.toAnyEndpoint())
        .authorizeHttpRequests(auth -> auth
            .requestMatchers(EndpointRequest.to("health", "info")).permitAll()
            .requestMatchers(EndpointRequest.toAnyEndpoint()).hasRole("ACTUATOR")
        )
        .httpBasic(Customizer.withDefaults());
    return http.build();
}

// SAFE: Sanitize sensitive values
management.endpoint.env.show-values=when-authorized
management.endpoint.configprops.show-values=when-authorized
# Add custom keys to sanitize
management.endpoint.env.keys-to-sanitize=password,secret,key,token,.*credentials.*
```

## Security Headers

### BAD - Missing Security Headers

```java
// VULNERABLE: Default headers only
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.headers(headers -> headers.disable());  // No security headers!
    return http.build();
}

// VULNERABLE: Weak Content-Security-Policy
.headers(headers -> headers
    .contentSecurityPolicy(csp -> csp.policyDirectives("default-src *"))
)
```

### GOOD - Comprehensive Security Headers

```java
// SAFE: Enable all recommended headers
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.headers(headers -> headers
        // Content Security Policy
        .contentSecurityPolicy(csp -> csp
            .policyDirectives("default-src 'self'; " +
                "script-src 'self'; " +
                "style-src 'self' 'unsafe-inline'; " +
                "img-src 'self' data:; " +
                "font-src 'self'; " +
                "frame-ancestors 'none'; " +
                "form-action 'self'")
        )
        // Prevent MIME sniffing
        .contentTypeOptions(Customizer.withDefaults())
        // XSS protection (legacy browsers)
        .xssProtection(xss -> xss.headerValue(
            XXssProtectionHeaderWriter.HeaderValue.ENABLED_MODE_BLOCK))
        // Frame options
        .frameOptions(frame -> frame.deny())
        // HSTS
        .httpStrictTransportSecurity(hsts -> hsts
            .includeSubDomains(true)
            .maxAgeInSeconds(31536000)
        )
        // Referrer policy
        .referrerPolicy(referrer -> referrer
            .policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN))
        // Permissions policy
        .permissionsPolicy(permissions -> permissions
            .policy("geolocation=(), camera=(), microphone=()"))
    );
    return http.build();
}
```

## Session Management

### BAD - Insecure Session Configuration

```java
// VULNERABLE: No session fixation protection
http.sessionManagement(session -> session
    .sessionFixation().none()  // Session fixation vulnerability!
);

// VULNERABLE: Too many concurrent sessions
http.sessionManagement(session -> session
    .maximumSessions(-1)  // Unlimited sessions per user
);

// VULNERABLE: Insecure session cookie
# application.properties
server.servlet.session.cookie.secure=false
server.servlet.session.cookie.http-only=false
```

### GOOD - Secure Session Configuration

```java
// SAFE: Proper session management
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.sessionManagement(session -> session
        .sessionFixation().newSession()  // New session on auth
        .maximumSessions(1)              // One session per user
        .maxSessionsPreventsLogin(true)  // Reject new logins
        .sessionRegistry(sessionRegistry())
        .invalidSessionUrl("/login?expired")
        .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
    );
    return http.build();
}

// SAFE: Secure session cookie configuration
# application.properties
server.servlet.session.cookie.secure=true
server.servlet.session.cookie.http-only=true
server.servlet.session.cookie.same-site=strict
server.servlet.session.timeout=30m
server.servlet.session.cookie.name=MYSESSIONID
```

## Quick Reference

| Issue | BAD | GOOD |
|-------|-----|------|
| CSRF | `csrf().disable()` globally | Disable only for stateless JWT APIs |
| CORS | `allowedOrigin("*")` with credentials | Explicit origin allowlist |
| Authorization | `anyRequest().permitAll()` | Explicit rules + `anyRequest().denyAll()` |
| Actuators | Expose all, no auth | Minimal exposure + authentication |
| Security Headers | `headers().disable()` | CSP, HSTS, X-Frame-Options, etc. |
| Sessions | No fixation protection | `sessionFixation().newSession()` |
