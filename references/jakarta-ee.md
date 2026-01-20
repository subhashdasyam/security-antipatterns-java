# Jakarta EE Security Patterns

**Framework:** Jakarta EE 10, Servlet 6.0, JAX-RS 3.1, EJB 4.0
**OWASP:** A01:2025 Broken Access Control, A02:2025 Security Misconfiguration

## Servlet Security

### BAD - Missing Security Constraints

```java
// VULNERABLE: No authentication required
@WebServlet("/admin/users")
public class AdminServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) {
        // No auth check - anyone can access!
        List<User> users = userService.getAllUsers();
        // ...
    }
}

// VULNERABLE: Manual auth check easily bypassed
protected void doGet(HttpServletRequest req, HttpServletResponse resp) {
    String role = (String) req.getSession().getAttribute("role");
    if (!"admin".equals(role)) {
        resp.sendRedirect("/login");
        return;  // Forgot to stop processing!
    }
    // Continues even after redirect...
}

// VULNERABLE: Incomplete web.xml security constraint
<!-- Only covers /admin/*, misses /admin -->
<security-constraint>
    <web-resource-collection>
        <url-pattern>/admin/*</url-pattern>
    </web-resource-collection>
    <auth-constraint>
        <role-name>admin</role-name>
    </auth-constraint>
</security-constraint>
```

### GOOD - Proper Servlet Security

```java
// SAFE: Declarative security with annotations
@WebServlet("/admin/users")
@ServletSecurity(@HttpConstraint(rolesAllowed = "admin"))
public class AdminServlet extends HttpServlet {
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) {
        // Only admins can reach this code
        List<User> users = userService.getAllUsers();
    }
}

// SAFE: Method-level security
@WebServlet("/documents/*")
@ServletSecurity(httpMethodConstraints = {
    @HttpMethodConstraint(value = "GET", rolesAllowed = {"user", "admin"}),
    @HttpMethodConstraint(value = "POST", rolesAllowed = "admin"),
    @HttpMethodConstraint(value = "DELETE", rolesAllowed = "admin")
})
public class DocumentServlet extends HttpServlet { }

// SAFE: Programmatic security check with proper return
protected void doGet(HttpServletRequest req, HttpServletResponse resp)
        throws IOException {
    if (!req.isUserInRole("admin")) {
        resp.sendError(HttpServletResponse.SC_FORBIDDEN, "Access denied");
        return;  // Stop processing
    }
    // Admin-only logic here
}

// SAFE: Complete web.xml constraints
<!-- web.xml -->
<security-constraint>
    <web-resource-collection>
        <web-resource-name>Admin Area</web-resource-name>
        <url-pattern>/admin</url-pattern>
        <url-pattern>/admin/*</url-pattern>
    </web-resource-collection>
    <auth-constraint>
        <role-name>admin</role-name>
    </auth-constraint>
    <user-data-constraint>
        <transport-guarantee>CONFIDENTIAL</transport-guarantee>
    </user-data-constraint>
</security-constraint>
```

## JAX-RS Security

### BAD - Unsecured JAX-RS Endpoints

```java
// VULNERABLE: No security on REST endpoint
@Path("/api/users")
public class UserResource {
    @GET
    @Path("/{id}")
    public User getUser(@PathParam("id") Long id) {
        return userService.findById(id);  // No auth required!
    }

    @DELETE
    @Path("/{id}")
    public void deleteUser(@PathParam("id") Long id) {
        userService.delete(id);  // Anyone can delete users!
    }
}

// VULNERABLE: Trusting client headers
@GET
@Path("/data")
public Response getData(@HeaderParam("X-User-Id") Long userId) {
    // Trusting client-provided user ID
    return Response.ok(dataService.getForUser(userId)).build();
}
```

### GOOD - Secured JAX-RS Endpoints

```java
// SAFE: Role-based security with annotations
@Path("/api/users")
@RolesAllowed({"user", "admin"})
public class UserResource {
    @Context
    private SecurityContext securityContext;

    @GET
    @Path("/{id}")
    public User getUser(@PathParam("id") Long id) {
        // Verify ownership
        User user = userService.findById(id);
        if (!isOwnerOrAdmin(user)) {
            throw new ForbiddenException("Access denied");
        }
        return user;
    }

    @DELETE
    @Path("/{id}")
    @RolesAllowed("admin")  // Only admins
    public void deleteUser(@PathParam("id") Long id) {
        userService.delete(id);
    }

    private boolean isOwnerOrAdmin(User user) {
        String currentUser = securityContext.getUserPrincipal().getName();
        return user.getUsername().equals(currentUser) ||
               securityContext.isUserInRole("admin");
    }
}

// SAFE: Get user from security context, not headers
@GET
@Path("/me")
public User getCurrentUser(@Context SecurityContext ctx) {
    String username = ctx.getUserPrincipal().getName();
    return userService.findByUsername(username);
}

// SAFE: Container-managed security
@ApplicationPath("/api")
public class RestApplication extends Application {
    @Override
    public Map<String, Object> getProperties() {
        Map<String, Object> props = new HashMap<>();
        props.put("jersey.config.server.provider.classnames",
            "org.glassfish.jersey.server.filter.RolesAllowedDynamicFeature");
        return props;
    }
}
```

## EJB Security

### BAD - Unsecured EJB Methods

```java
// VULNERABLE: No security annotations
@Stateless
public class PaymentBean {
    public void processRefund(Long orderId, BigDecimal amount) {
        // Anyone can call this!
        paymentService.refund(orderId, amount);
    }
}

// VULNERABLE: PermitAll on sensitive operations
@Stateless
@PermitAll
public class AdminBean {
    public void deleteAllUsers() {  // Anyone can call!
        userRepository.deleteAll();
    }
}
```

### GOOD - Secured EJB Methods

```java
// SAFE: Method-level security
@Stateless
public class PaymentBean {
    @RolesAllowed({"admin", "finance"})
    public void processRefund(Long orderId, BigDecimal amount) {
        paymentService.refund(orderId, amount);
    }

    @RolesAllowed("user")
    public Payment getPaymentStatus(Long paymentId) {
        return paymentRepository.findById(paymentId).orElseThrow();
    }

    @DenyAll  // Explicitly deny - under construction
    public void newFeature() {
        // Not ready yet
    }
}

// SAFE: Class-level default with method overrides
@Stateless
@RolesAllowed("user")  // Default for all methods
public class OrderBean {
    public Order getOrder(Long id) {
        // Inherits @RolesAllowed("user")
        return orderRepository.findById(id).orElseThrow();
    }

    @RolesAllowed("admin")  // Override for this method
    public void cancelOrder(Long id) {
        orderRepository.cancel(id);
    }

    @PermitAll  // Public method
    public List<Product> getProducts() {
        return productRepository.findAll();
    }
}

// SAFE: Programmatic security
@Stateless
public class DocumentBean {
    @Resource
    private SessionContext ctx;

    @RolesAllowed({"user", "admin"})
    public Document getDocument(Long id) {
        Document doc = documentRepository.findById(id).orElseThrow();

        // Additional ownership check
        String caller = ctx.getCallerPrincipal().getName();
        if (!doc.getOwner().equals(caller) && !ctx.isCallerInRole("admin")) {
            throw new EJBAccessException("Not authorized");
        }
        return doc;
    }
}
```

## Request Validation

### BAD - Trusting Request Data

```java
// VULNERABLE: Trust X-Forwarded-For without validation
@WebFilter("/*")
public class IpFilter implements Filter {
    public void doFilter(ServletRequest req, ServletResponse resp, FilterChain chain) {
        HttpServletRequest httpReq = (HttpServletRequest) req;
        String clientIp = httpReq.getHeader("X-Forwarded-For");  // Spoofable!
        if (isBlocked(clientIp)) {
            ((HttpServletResponse) resp).sendError(403);
            return;
        }
        chain.doFilter(req, resp);
    }
}

// VULNERABLE: Trust Host header for URL generation
String host = request.getHeader("Host");
String resetUrl = "https://" + host + "/reset?token=" + token;  // Host header injection!
```

### GOOD - Validate Request Headers

```java
// SAFE: Use remote address, or validate proxy chain
@WebFilter("/*")
public class IpFilter implements Filter {
    private static final Set<String> TRUSTED_PROXIES = Set.of("10.0.0.1", "10.0.0.2");

    public void doFilter(ServletRequest req, ServletResponse resp, FilterChain chain)
            throws IOException, ServletException {
        HttpServletRequest httpReq = (HttpServletRequest) req;

        String clientIp = getClientIp(httpReq);
        if (isBlocked(clientIp)) {
            ((HttpServletResponse) resp).sendError(403);
            return;
        }
        chain.doFilter(req, resp);
    }

    private String getClientIp(HttpServletRequest request) {
        // Only trust X-Forwarded-For from known proxies
        String remoteAddr = request.getRemoteAddr();
        if (!TRUSTED_PROXIES.contains(remoteAddr)) {
            return remoteAddr;
        }

        String xff = request.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isEmpty()) {
            // Get first IP (original client)
            return xff.split(",")[0].trim();
        }
        return remoteAddr;
    }
}

// SAFE: Use configured base URL, not Host header
@Inject
@ConfigProperty(name = "app.base-url")
private String baseUrl;

public String generateResetUrl(String token) {
    return baseUrl + "/reset?token=" + URLEncoder.encode(token, StandardCharsets.UTF_8);
}
```

## Cookie Security

### BAD - Insecure Cookie Configuration

```java
// VULNERABLE: Session cookie without security flags
Cookie sessionCookie = new Cookie("JSESSIONID", sessionId);
response.addCookie(sessionCookie);  // Missing HttpOnly, Secure, SameSite

// VULNERABLE: Sensitive data in cookie
Cookie userCookie = new Cookie("user_data", userData);
userCookie.setMaxAge(86400 * 365);  // 1 year!
response.addCookie(userCookie);
```

### GOOD - Secure Cookie Configuration

```java
// SAFE: Secure cookie settings
Cookie sessionCookie = new Cookie("JSESSIONID", sessionId);
sessionCookie.setHttpOnly(true);
sessionCookie.setSecure(true);  // HTTPS only
sessionCookie.setPath("/");
sessionCookie.setMaxAge(-1);  // Session cookie
// SameSite via header (Servlet 6.0+ or response header)
response.setHeader("Set-Cookie",
    sessionCookie.getName() + "=" + sessionCookie.getValue() +
    "; HttpOnly; Secure; SameSite=Strict; Path=/");

// SAFE: web.xml session config (Servlet 3.0+)
<!-- web.xml -->
<session-config>
    <session-timeout>30</session-timeout>
    <cookie-config>
        <http-only>true</http-only>
        <secure>true</secure>
        <max-age>1800</max-age>
    </cookie-config>
    <tracking-mode>COOKIE</tracking-mode>
</session-config>
```

## Quick Reference

| Issue | BAD | GOOD |
|-------|-----|------|
| Servlet auth | No constraint | `@ServletSecurity(@HttpConstraint(rolesAllowed = "admin"))` |
| JAX-RS auth | No annotation | `@RolesAllowed`, check `SecurityContext` |
| EJB security | `@PermitAll` on sensitive | `@RolesAllowed`, `@DenyAll` for WIP |
| X-Forwarded-For | Trust blindly | Validate proxy chain |
| Host header | Use for URLs | Configure base URL |
| Cookies | No flags | HttpOnly, Secure, SameSite=Strict |
