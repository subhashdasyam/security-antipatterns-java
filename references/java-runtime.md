# Java Runtime Security

**CWE:** CWE-94 (Code Injection), CWE-1333 (ReDoS), CWE-470 (Unsafe Reflection)
**OWASP:** A03:2025 Injection, A10:2025 Mishandling of Exceptional Conditions

## Reflection Security (CWE-470)

### BAD - Unsafe Reflection

```java
// VULNERABLE: Class.forName with user input
public Object createInstance(String className) throws Exception {
    Class<?> clazz = Class.forName(className);  // Arbitrary class loading!
    return clazz.getDeclaredConstructor().newInstance();
}

// VULNERABLE: Method invocation from user input
public Object invoke(String className, String methodName, Object[] args) throws Exception {
    Class<?> clazz = Class.forName(className);
    Method method = clazz.getMethod(methodName);  // Arbitrary method call!
    return method.invoke(clazz.getDeclaredConstructor().newInstance(), args);
}

// VULNERABLE: Accessing private fields
public void setField(Object obj, String fieldName, Object value) throws Exception {
    Field field = obj.getClass().getDeclaredField(fieldName);
    field.setAccessible(true);  // Bypasses encapsulation!
    field.set(obj, value);
}
```

### GOOD - Safe Reflection

```java
// SAFE: Allowlist of permitted classes
private static final Set<Class<?>> ALLOWED_CLASSES = Set.of(
    UserHandler.class,
    OrderHandler.class,
    ProductHandler.class
);

public Object createInstance(String className) throws Exception {
    Class<?> clazz = Class.forName(className);
    if (!ALLOWED_CLASSES.contains(clazz)) {
        throw new SecurityException("Class not allowed: " + className);
    }
    return clazz.getDeclaredConstructor().newInstance();
}

// SAFE: Use sealed classes (Java 17+) to limit inheritance
public sealed interface Handler permits UserHandler, OrderHandler, ProductHandler {
    void handle(Request request);
}

// SAFE: Factory pattern instead of reflection
public class HandlerFactory {
    private static final Map<String, Supplier<Handler>> HANDLERS = Map.of(
        "user", UserHandler::new,
        "order", OrderHandler::new,
        "product", ProductHandler::new
    );

    public Handler createHandler(String type) {
        Supplier<Handler> supplier = HANDLERS.get(type);
        if (supplier == null) {
            throw new IllegalArgumentException("Unknown handler type: " + type);
        }
        return supplier.get();
    }
}

// SAFE: Validate field access
private static final Set<String> ALLOWED_FIELDS = Set.of("name", "email", "status");

public void setField(Object obj, String fieldName, Object value) throws Exception {
    if (!ALLOWED_FIELDS.contains(fieldName)) {
        throw new SecurityException("Field not allowed: " + fieldName);
    }
    Field field = obj.getClass().getDeclaredField(fieldName);
    // Check if field is actually declared accessible
    if (!Modifier.isPublic(field.getModifiers())) {
        throw new SecurityException("Cannot access non-public field");
    }
    field.set(obj, value);
}
```

## Script Engine Injection (CWE-94)

### BAD - Unsafe Script Execution

```java
// VULNERABLE: Executing user-provided scripts
public Object evaluate(String userScript) throws Exception {
    ScriptEngineManager manager = new ScriptEngineManager();
    ScriptEngine engine = manager.getEngineByName("javascript");
    return engine.eval(userScript);  // Arbitrary code execution!
}

// VULNERABLE: Expression Language injection
public Object evalExpression(String expression) {
    ExpressionFactory factory = ExpressionFactory.newInstance();
    ELContext context = new StandardELContext(factory);
    ValueExpression ve = factory.createValueExpression(context, expression, Object.class);
    return ve.getValue(context);  // Can call arbitrary methods!
}

// VULNERABLE: OGNL injection
public Object evalOgnl(String expression, Object root) throws Exception {
    return Ognl.getValue(expression, root);  // Struts2 CVE-like vulnerability
}
```

### GOOD - Safe Expression Evaluation

```java
// SAFE: Use a safe expression language with limited capabilities
// For simple calculations, use a purpose-built parser
public double evaluateMath(String expression) {
    // Use a safe math parser like exp4j
    Expression e = new ExpressionBuilder(expression)
        .variables("x", "y")
        .build()
        .setVariable("x", 2.3)
        .setVariable("y", 3.14);
    return e.evaluate();
}

// SAFE: If scripting needed, use GraalJS with sandboxing
public Object evaluateWithSandbox(String script) {
    Context context = Context.newBuilder("js")
        .allowAllAccess(false)       // Disable all access by default
        .allowIO(false)              // No file I/O
        .allowNativeAccess(false)    // No native calls
        .allowCreateThread(false)    // No thread creation
        .allowHostAccess(HostAccess.NONE)  // No Java interop
        .option("engine.WarnInterpreterOnly", "false")
        .build();

    try {
        return context.eval("js", script);
    } finally {
        context.close();
    }
}

// SAFE: Template engines instead of script evaluation
public String processTemplate(String templateName, Map<String, Object> data) {
    // Thymeleaf, FreeMarker, etc. - controlled execution
    Context ctx = new Context();
    ctx.setVariables(data);
    return templateEngine.process(templateName, ctx);
}

// SAFE: Allowlist of operations for SpEL
SpelParserConfiguration config = new SpelParserConfiguration(
    SpelCompilerMode.OFF,  // Disable compilation
    null
);
ExpressionParser parser = new SpelExpressionParser(config);
StandardEvaluationContext context = new StandardEvaluationContext();
// Only add safe functions/properties to context
```

## Regular Expression DoS (ReDoS) (CWE-1333)

### BAD - Vulnerable Regex Patterns

```java
// VULNERABLE: Catastrophic backtracking
Pattern emailPattern = Pattern.compile("^([a-zA-Z0-9]+)+@[a-zA-Z0-9]+\\.[a-zA-Z]+$");
// Input: "aaaaaaaaaaaaaaaaaaaaaaaaaaa!" causes exponential backtracking

// VULNERABLE: Nested quantifiers
Pattern pattern = Pattern.compile("(a+)+b");
// Input: "aaaaaaaaaaaaaaaaaaaaaaaaa!" causes ReDoS

// VULNERABLE: Overlapping alternations
Pattern pattern = Pattern.compile("(a|a)+b");

// VULNERABLE: User-provided regex
public boolean matches(String userRegex, String input) {
    return Pattern.compile(userRegex).matcher(input).matches();  // User controls regex!
}
```

### GOOD - Safe Regex Patterns

```java
// SAFE: Possessive quantifiers prevent backtracking
Pattern emailPattern = Pattern.compile("^[a-zA-Z0-9]++@[a-zA-Z0-9]++\\.[a-zA-Z]++$");

// SAFE: Atomic groups (Java doesn't support directly, use possessive)
Pattern pattern = Pattern.compile("(?>[a-z]+)@(?>[a-z]+)\\.(?>[a-z]+)");

// SAFE: Bounded repetition
Pattern pattern = Pattern.compile("^[a-zA-Z0-9]{1,100}@[a-zA-Z0-9]{1,100}\\.[a-zA-Z]{2,10}$");

// SAFE: Timeout for regex matching
public boolean safeMatch(Pattern pattern, String input) {
    ExecutorService executor = Executors.newSingleThreadExecutor();
    Future<Boolean> future = executor.submit(() -> pattern.matcher(input).matches());
    try {
        return future.get(100, TimeUnit.MILLISECONDS);  // 100ms timeout
    } catch (TimeoutException e) {
        future.cancel(true);
        throw new IllegalArgumentException("Input too complex for pattern");
    } catch (Exception e) {
        throw new RuntimeException("Regex matching failed", e);
    } finally {
        executor.shutdownNow();
    }
}

// SAFE: Validate and limit user regex
private static final int MAX_REGEX_LENGTH = 100;
private static final Pattern SAFE_REGEX = Pattern.compile("^[a-zA-Z0-9.*+?\\[\\]{}()^$|\\\\-]+$");

public Pattern compileUserRegex(String userRegex) {
    if (userRegex.length() > MAX_REGEX_LENGTH) {
        throw new IllegalArgumentException("Regex too long");
    }
    if (!SAFE_REGEX.matcher(userRegex).matches()) {
        throw new IllegalArgumentException("Regex contains disallowed characters");
    }
    // Still wrap in timeout for safety
    return Pattern.compile(userRegex);
}
```

## Java Version-Specific Security Features

### Java 17+ Features

```java
// SAFE: Sealed classes for controlled type hierarchies
public sealed class Payment permits CreditCardPayment, BankTransfer, CryptoPayment {
    // Only these three subclasses can exist
}

// SAFE: Records for immutable data transfer objects
public record UserDTO(
    @NotBlank String username,
    @Email String email
) {
    // Immutable by default, no setter injection
}

// SAFE: Pattern matching for type-safe checks
public void processPayment(Payment payment) {
    switch (payment) {
        case CreditCardPayment cc -> processCreditCard(cc);
        case BankTransfer bt -> processBankTransfer(bt);
        case CryptoPayment cp -> processCrypto(cp);
    }
}

// SAFE: Enhanced random API
RandomGenerator rng = RandomGeneratorFactory.of("L64X128MixRandom").create();
// For security, still use SecureRandom
RandomGenerator secureRng = SecureRandom.getInstanceStrong();
```

### Java 21+ Features

```java
// SAFE: Virtual threads - be careful with thread-locals
try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
    executor.submit(() -> {
        // Virtual threads shouldn't hold thread-local secrets long
        // Clear sensitive data promptly
    });
}

// SAFE: Scoped values (preview) - replacement for ThreadLocal
// More secure than ThreadLocal for passing context
private static final ScopedValue<User> CURRENT_USER = ScopedValue.newInstance();

public void handleRequest(User user, Runnable task) {
    ScopedValue.where(CURRENT_USER, user).run(task);
}

// SAFE: Pattern matching in switch - exhaustive checking
public String getPaymentMethod(Payment payment) {
    return switch (payment) {
        case CreditCardPayment cc -> "Credit Card: " + cc.lastFour();
        case BankTransfer bt -> "Bank: " + bt.bankName();
        case CryptoPayment cp -> "Crypto: " + cp.walletAddress();
        // Compiler ensures all cases handled
    };
}
```

## Security Manager Deprecation

### BAD - Relying on Deprecated Security Manager

```java
// DEPRECATED: Security Manager is deprecated for removal (Java 17+)
SecurityManager sm = System.getSecurityManager();
if (sm != null) {
    sm.checkPermission(new RuntimePermission("createClassLoader"));
}

// DEPRECATED: Policy-based security
Policy.setPolicy(new MyPolicy());
```

### GOOD - Modern Security Approaches

```java
// SAFE: Use module system for encapsulation (Java 9+)
// module-info.java
module myapp.core {
    exports com.myapp.api;  // Only export public API
    // Internal packages not exported
}

// SAFE: Use ProcessBuilder restrictions
ProcessBuilder pb = new ProcessBuilder("ls", "-la");
pb.redirectErrorStream(true);
// Don't allow shell interpretation of user input

// SAFE: Container-based isolation
// Use Docker/Kubernetes with resource limits and network policies

// SAFE: JVM flags for security
// -Djava.security.properties=/path/to/custom.security
// --illegal-access=deny  (Java 16+)
```

## Error Handling Security

### BAD - Information Leakage in Errors

```java
// VULNERABLE: Stack trace in response
@ExceptionHandler(Exception.class)
public ResponseEntity<String> handleError(Exception e) {
    return ResponseEntity.status(500).body(e.toString());  // Exposes internals!
}

// VULNERABLE: Detailed error messages
catch (SQLException e) {
    throw new RuntimeException("Database error: " + e.getMessage());  // SQL details!
}

// VULNERABLE: Different errors reveal system state
if (!userExists(username)) {
    throw new UserNotFoundException("User not found: " + username);  // Enumeration
}
if (!passwordMatches(password)) {
    throw new InvalidPasswordException("Invalid password");  // Different error
}
```

### GOOD - Safe Error Handling

```java
// SAFE: Generic error responses
@ExceptionHandler(Exception.class)
public ResponseEntity<ErrorResponse> handleError(Exception e) {
    log.error("Internal error", e);  // Log details internally
    return ResponseEntity.status(500)
        .body(new ErrorResponse("An internal error occurred", generateErrorId()));
}

// SAFE: Consistent authentication errors
public void authenticate(String username, String password) {
    User user = userRepository.findByUsername(username);
    String hash = user != null ? user.getPasswordHash() : DUMMY_HASH;
    boolean valid = passwordEncoder.matches(password, hash);

    if (user == null || !valid) {
        throw new AuthenticationException("Invalid credentials");  // Same message
    }
}

// SAFE: Sanitize error messages
catch (SQLException e) {
    log.error("Database error", e);
    throw new ServiceException("Unable to complete operation");  // Generic
}
```

## Quick Reference

| Vulnerability | BAD | GOOD |
|--------------|-----|------|
| Reflection | `Class.forName(userInput)` | Allowlist of classes, factory pattern |
| Script injection | `scriptEngine.eval(userScript)` | Sandboxed GraalJS, safe expression parsers |
| ReDoS | `(a+)+b` patterns | Possessive quantifiers, bounded repetition, timeouts |
| Error leakage | Return stack traces | Log internally, return generic messages |
| Thread-local secrets | Long-lived ThreadLocal | ScopedValue (Java 21+), prompt clearing |

## Version Security Summary

| Version | Security Features |
|---------|------------------|
| Java 11 | TLS 1.3, stronger crypto defaults |
| Java 17 | Sealed classes, records, Security Manager deprecated |
| Java 21 | Virtual threads, ScopedValue, pattern matching improvements |

All LTS versions should use latest patch for security fixes.
