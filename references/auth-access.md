# Authentication and Access Control

**CWE:** CWE-862 (Missing Authorization), CWE-863 (Incorrect Authorization), CWE-287 (Improper Authentication)
**OWASP:** A01:2025 Broken Access Control, A07:2025 Authentication Failures

## Broken Object Level Authorization (BOLA)

### BAD - Missing Ownership Verification

```java
// VULNERABLE: No ownership check - any user can access any order
@GetMapping("/api/orders/{orderId}")
public Order getOrder(@PathVariable Long orderId) {
    return orderRepository.findById(orderId)
        .orElseThrow(() -> new NotFoundException("Order not found"));
}

// VULNERABLE: Trusting client-provided user ID
@GetMapping("/api/users/{userId}/profile")
public UserProfile getProfile(@PathVariable Long userId) {
    return userRepository.findById(userId).getProfile();
}

// VULNERABLE: Batch operations without ownership check
@PostMapping("/api/orders/bulk-delete")
public void deleteOrders(@RequestBody List<Long> orderIds) {
    orderRepository.deleteAllById(orderIds);  // Deletes any orders!
}
```

### GOOD - Proper Authorization Checks

```java
// SAFE: Verify resource ownership
@GetMapping("/api/orders/{orderId}")
public Order getOrder(@PathVariable Long orderId, @AuthenticationPrincipal User user) {
    Order order = orderRepository.findById(orderId)
        .orElseThrow(() -> new NotFoundException("Order not found"));
    if (!order.getUserId().equals(user.getId())) {
        throw new AccessDeniedException("Not authorized to access this order");
    }
    return order;
}

// SAFE: Query with user constraint
@GetMapping("/api/orders/{orderId}")
public Order getOrder(@PathVariable Long orderId, @AuthenticationPrincipal User user) {
    return orderRepository.findByIdAndUserId(orderId, user.getId())
        .orElseThrow(() -> new NotFoundException("Order not found"));
}

// SAFE: Use Spring Security method security
@PreAuthorize("@orderSecurity.isOwner(#orderId, authentication)")
@GetMapping("/api/orders/{orderId}")
public Order getOrder(@PathVariable Long orderId) {
    return orderRepository.findById(orderId).orElseThrow();
}

// Security service
@Component("orderSecurity")
public class OrderSecurityService {
    public boolean isOwner(Long orderId, Authentication auth) {
        User user = (User) auth.getPrincipal();
        return orderRepository.existsByIdAndUserId(orderId, user.getId());
    }
}
```

## Broken Function Level Authorization (BFLA)

### BAD - Missing Role Checks

```java
// VULNERABLE: No role verification for admin endpoint
@DeleteMapping("/api/admin/users/{userId}")
public void deleteUser(@PathVariable Long userId) {
    userRepository.deleteById(userId);
}

// VULNERABLE: Trusting client-side role claims
@PostMapping("/api/promote")
public void promoteUser(@RequestBody PromoteRequest request) {
    User user = userRepository.findById(request.getUserId()).orElseThrow();
    user.setRole(request.getNewRole());  // User can make themselves admin!
    userRepository.save(user);
}
```

### GOOD - Role-Based Access Control

```java
// SAFE: Spring Security role annotation
@PreAuthorize("hasRole('ADMIN')")
@DeleteMapping("/api/admin/users/{userId}")
public void deleteUser(@PathVariable Long userId) {
    userRepository.deleteById(userId);
}

// SAFE: Multiple role requirements
@PreAuthorize("hasAnyRole('ADMIN', 'MODERATOR')")
@PutMapping("/api/content/{id}/approve")
public void approveContent(@PathVariable Long id) {
    contentService.approve(id);
}

// SAFE: Server-side role validation
@PostMapping("/api/promote")
@PreAuthorize("hasRole('ADMIN')")
public void promoteUser(@RequestBody PromoteRequest request, @AuthenticationPrincipal User admin) {
    // Only allow promotion up to one level below admin's role
    if (!canPromoteTo(admin.getRole(), request.getNewRole())) {
        throw new AccessDeniedException("Cannot promote to this role");
    }
    userService.promoteUser(request.getUserId(), request.getNewRole());
}
```

## Session Management

### BAD - Insecure Session Handling

```java
// VULNERABLE: Predictable session ID
String sessionId = "user_" + userId;  // Easily guessable

// VULNERABLE: Session fixation - not regenerating session after login
@PostMapping("/login")
public void login(@RequestBody LoginRequest request, HttpSession session) {
    User user = authenticate(request);
    session.setAttribute("user", user);
    // Session ID unchanged - session fixation vulnerability!
}

// VULNERABLE: Long session timeout
session.setMaxInactiveInterval(86400 * 30);  // 30 days!

// VULNERABLE: Session in URL
response.encodeURL("/dashboard");  // Adds JSESSIONID to URL
```

### GOOD - Secure Session Management

```java
// SAFE: Regenerate session after authentication
@PostMapping("/login")
public void login(@RequestBody LoginRequest request, HttpServletRequest httpRequest) {
    User user = authenticate(request);

    // Invalidate old session and create new one
    HttpSession oldSession = httpRequest.getSession(false);
    if (oldSession != null) {
        oldSession.invalidate();
    }
    HttpSession newSession = httpRequest.getSession(true);
    newSession.setAttribute("user", user);
}

// SAFE: Spring Security handles session fixation by default
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.sessionManagement(session -> session
        .sessionFixation().newSession()  // Create new session on auth
        .maximumSessions(1)              // Prevent concurrent logins
        .maxSessionsPreventsLogin(true)
    );
    return http.build();
}

// SAFE: Secure session cookie configuration
@Bean
public ServletContextInitializer servletContextInitializer() {
    return servletContext -> {
        SessionCookieConfig config = servletContext.getSessionCookieConfig();
        config.setHttpOnly(true);
        config.setSecure(true);
        config.setMaxAge(3600);  // 1 hour
    };
}
```

## JWT Security

### BAD - Insecure JWT Implementation

```java
// VULNERABLE: Weak secret key
String secret = "mysecret";  // Too short, easily brute-forced

// VULNERABLE: Accepting 'none' algorithm
Claims claims = Jwts.parser()
    .setSigningKey(secret)
    .parseClaimsJws(token)  // May accept alg:none!
    .getBody();

// VULNERABLE: Not validating claims
String userId = claims.getSubject();
// Not checking expiration, issuer, audience

// VULNERABLE: Storing sensitive data in JWT payload
String jwt = Jwts.builder()
    .setSubject(user.getId())
    .claim("password", user.getPassword())  // Never store passwords!
    .claim("ssn", user.getSsn())            // No PII in tokens!
    .signWith(key)
    .compact();

// VULNERABLE: Storing JWT in localStorage
// (client-side) localStorage.setItem("token", jwt);  // XSS can steal it
```

### GOOD - Secure JWT Implementation

```java
// SAFE: Strong secret key (256 bits minimum for HS256)
private static final SecretKey SECRET_KEY = Keys.secretKeyFor(SignatureAlgorithm.HS256);

// SAFE: Or use asymmetric keys (RS256)
private static final KeyPair KEY_PAIR = Keys.keyPairFor(SignatureAlgorithm.RS256);

// SAFE: Create JWT with proper claims
public String createToken(User user) {
    Instant now = Instant.now();
    return Jwts.builder()
        .setSubject(user.getId().toString())
        .setIssuer("myapp")
        .setAudience("myapp-api")
        .setIssuedAt(Date.from(now))
        .setExpiration(Date.from(now.plus(Duration.ofHours(1))))
        .claim("roles", user.getRoles())  // Only non-sensitive data
        .signWith(SECRET_KEY)
        .compact();
}

// SAFE: Validate JWT with all checks
public Claims validateToken(String token) {
    return Jwts.parserBuilder()
        .setSigningKey(SECRET_KEY)
        .requireIssuer("myapp")
        .requireAudience("myapp-api")
        .build()
        .parseClaimsJws(token)
        .getBody();
}

// SAFE: Store JWT in HttpOnly cookie
public void setAuthCookie(HttpServletResponse response, String token) {
    Cookie cookie = new Cookie("auth_token", token);
    cookie.setHttpOnly(true);
    cookie.setSecure(true);
    cookie.setPath("/");
    cookie.setMaxAge(3600);
    cookie.setAttribute("SameSite", "Strict");
    response.addCookie(cookie);
}
```

## Password Authentication

### BAD - Insecure Authentication

```java
// VULNERABLE: Timing attack on password comparison
public boolean authenticate(String username, String password) {
    User user = userRepository.findByUsername(username);
    return user != null && user.getPassword().equals(password);  // Timing leak!
}

// VULNERABLE: Different responses reveal user existence
@PostMapping("/login")
public ResponseEntity<?> login(@RequestBody LoginRequest request) {
    User user = userRepository.findByUsername(request.getUsername());
    if (user == null) {
        return ResponseEntity.badRequest().body("User not found");  // Reveals existence!
    }
    if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
        return ResponseEntity.badRequest().body("Wrong password");  // Different message!
    }
    return ResponseEntity.ok(createSession(user));
}
```

### GOOD - Secure Authentication

```java
// SAFE: Constant-time comparison and consistent responses
@PostMapping("/login")
public ResponseEntity<?> login(@RequestBody LoginRequest request) {
    User user = userRepository.findByUsername(request.getUsername());

    // Always perform password check (prevents timing attacks)
    String storedHash = user != null ? user.getPassword() : DUMMY_HASH;
    boolean valid = passwordEncoder.matches(request.getPassword(), storedHash);

    if (user == null || !valid) {
        // Same message regardless of failure reason
        return ResponseEntity.status(401).body("Invalid credentials");
    }

    return ResponseEntity.ok(createSession(user));
}

// SAFE: Spring Security authentication
@Bean
public AuthenticationManager authenticationManager(
        UserDetailsService userDetailsService,
        PasswordEncoder passwordEncoder) {
    DaoAuthenticationProvider provider = new DaoAuthenticationProvider();
    provider.setUserDetailsService(userDetailsService);
    provider.setPasswordEncoder(passwordEncoder);
    provider.setHideUserNotFoundExceptions(true);  // Consistent error messages
    return new ProviderManager(provider);
}
```

## Quick Reference

| Vulnerability | BAD | GOOD |
|--------------|-----|------|
| BOLA | No ownership check | `order.getUserId().equals(user.getId())` |
| BFLA | Missing role check | `@PreAuthorize("hasRole('ADMIN')")` |
| Session Fixation | Reusing session after login | `session.invalidate()` + new session |
| JWT Storage | localStorage | HttpOnly cookie |
| JWT Secret | Short string | `Keys.secretKeyFor(SignatureAlgorithm.HS256)` |
| User Enumeration | Different error messages | Same message for all auth failures |
