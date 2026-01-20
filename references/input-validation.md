# Input Validation

**CWE:** CWE-20 (Improper Input Validation), CWE-434 (Unrestricted Upload), CWE-915 (Mass Assignment)
**OWASP:** A03:2025 Injection, A04:2025 Insecure Design

## Bean Validation (JSR 380)

### BAD - Missing Input Validation

```java
// VULNERABLE: No validation on DTO fields
public class UserDTO {
    private String username;
    private String email;
    private int age;
    // Accepts anything!
}

// VULNERABLE: Controller without validation
@PostMapping("/users")
public User createUser(@RequestBody UserDTO dto) {
    return userService.create(dto);  // No validation!
}

// VULNERABLE: Manual validation that's incomplete
@PostMapping("/users")
public User createUser(@RequestBody UserDTO dto) {
    if (dto.getUsername() == null) {
        throw new BadRequestException("Username required");
    }
    // Missing email format check, length limits, etc.
    return userService.create(dto);
}
```

### GOOD - Proper Bean Validation

```java
// SAFE: DTO with Bean Validation annotations
import jakarta.validation.constraints.*;

public class UserDTO {
    @NotBlank(message = "Username is required")
    @Size(min = 3, max = 50, message = "Username must be 3-50 characters")
    @Pattern(regexp = "^[a-zA-Z0-9_]+$", message = "Username must be alphanumeric")
    private String username;

    @NotBlank(message = "Email is required")
    @Email(message = "Invalid email format")
    private String email;

    @Min(value = 13, message = "Must be at least 13 years old")
    @Max(value = 150, message = "Invalid age")
    private int age;

    @NotBlank
    @Size(min = 8, max = 100)
    @Pattern(regexp = "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d).*$",
             message = "Password must contain uppercase, lowercase, and digit")
    private String password;
}

// SAFE: Controller with @Valid
@PostMapping("/users")
public User createUser(@Valid @RequestBody UserDTO dto) {
    return userService.create(dto);
}

// SAFE: Custom constraint for complex validation
@Target({ElementType.FIELD})
@Retention(RetentionPolicy.RUNTIME)
@Constraint(validatedBy = SafeHtmlValidator.class)
public @interface SafeHtml {
    String message() default "Contains unsafe HTML";
    Class<?>[] groups() default {};
    Class<? extends Payload>[] payload() default {};
}
```

## File Upload Validation

### BAD - Insecure File Upload

```java
// VULNERABLE: Trust filename from client
@PostMapping("/upload")
public void uploadFile(@RequestParam MultipartFile file) {
    String filename = file.getOriginalFilename();  // User-controlled!
    Path path = Paths.get("/uploads/" + filename);  // Path traversal!
    Files.copy(file.getInputStream(), path);
}

// VULNERABLE: Trust content type header
if (file.getContentType().equals("image/png")) {
    // Content-Type can be spoofed!
    saveImage(file);
}

// VULNERABLE: No size limit
@PostMapping("/upload")
public void upload(@RequestParam MultipartFile file) {
    // Can upload gigabytes, causing DoS
}

// VULNERABLE: Allow executable extensions
if (filename.endsWith(".jpg") || filename.endsWith(".exe")) {
    save(file);  // Allows .exe files!
}
```

### GOOD - Secure File Upload

```java
// SAFE: Generate server-side filename
@PostMapping("/upload")
public String uploadFile(@RequestParam MultipartFile file) {
    // Validate file size
    if (file.getSize() > MAX_FILE_SIZE) {
        throw new BadRequestException("File too large");
    }

    // Validate content type by checking magic bytes
    String mimeType = detectMimeType(file.getInputStream());
    if (!ALLOWED_TYPES.contains(mimeType)) {
        throw new BadRequestException("File type not allowed");
    }

    // Generate safe filename
    String extension = getExtensionFromMimeType(mimeType);
    String filename = UUID.randomUUID() + "." + extension;

    // Store outside web root
    Path uploadPath = uploadDirectory.resolve(filename);
    Files.copy(file.getInputStream(), uploadPath);

    return filename;
}

// SAFE: Validate file content, not just extension
private String detectMimeType(InputStream is) throws IOException {
    // Use Apache Tika for content-based detection
    Tika tika = new Tika();
    return tika.detect(is);
}

// SAFE: Spring configuration for file size limits
@Configuration
public class FileUploadConfig {
    @Bean
    public MultipartConfigElement multipartConfigElement() {
        MultipartConfigFactory factory = new MultipartConfigFactory();
        factory.setMaxFileSize(DataSize.ofMegabytes(5));
        factory.setMaxRequestSize(DataSize.ofMegabytes(10));
        return factory.createMultipartConfig();
    }
}

// SAFE: Allowlist of permitted extensions
private static final Set<String> ALLOWED_EXTENSIONS = Set.of("jpg", "jpeg", "png", "gif", "pdf");
private static final Set<String> ALLOWED_MIME_TYPES = Set.of(
    "image/jpeg", "image/png", "image/gif", "application/pdf"
);
```

## Mass Assignment Protection

### BAD - Unprotected Mass Assignment

```java
// VULNERABLE: Binding all request parameters to entity
@PostMapping("/users")
public User createUser(User user) {
    return userRepository.save(user);  // Can set isAdmin=true!
}

// VULNERABLE: Using same DTO for create and admin operations
public class UserDTO {
    private String username;
    private String email;
    private boolean isAdmin;  // User can set this!
    private String role;      // User can set this!
}

// VULNERABLE: Merging request data into entity
@PutMapping("/users/{id}")
public User updateUser(@PathVariable Long id, @RequestBody Map<String, Object> updates) {
    User user = userRepository.findById(id).orElseThrow();
    BeanUtils.copyProperties(updates, user);  // Copies everything!
    return userRepository.save(user);
}
```

### GOOD - Protected Mass Assignment

```java
// SAFE: Separate DTOs for different operations
public class UserCreateDTO {
    @NotBlank
    private String username;
    @Email
    private String email;
    @NotBlank
    private String password;
    // No admin or role fields
}

public class UserAdminDTO {
    private String username;
    private String email;
    private boolean isAdmin;  // Only admin can use this DTO
    private String role;
}

// SAFE: Explicit field mapping
@PostMapping("/users")
public User createUser(@Valid @RequestBody UserCreateDTO dto) {
    User user = new User();
    user.setUsername(dto.getUsername());
    user.setEmail(dto.getEmail());
    user.setPassword(passwordEncoder.encode(dto.getPassword()));
    user.setRole("USER");  // Server sets default role
    user.setAdmin(false);  // Server sets admin flag
    return userRepository.save(user);
}

// SAFE: Allowlist of updatable fields
@PutMapping("/users/{id}")
public User updateUser(@PathVariable Long id, @Valid @RequestBody UserUpdateDTO dto) {
    User user = userRepository.findById(id).orElseThrow();
    // Only update allowed fields
    if (dto.getUsername() != null) user.setUsername(dto.getUsername());
    if (dto.getEmail() != null) user.setEmail(dto.getEmail());
    // isAdmin and role NOT updated from DTO
    return userRepository.save(user);
}

// SAFE: Use MapStruct with ignore
@Mapper
public interface UserMapper {
    @Mapping(target = "isAdmin", ignore = true)
    @Mapping(target = "role", ignore = true)
    @Mapping(target = "id", ignore = true)
    User toEntity(UserCreateDTO dto);
}
```

## URL and Redirect Validation

### BAD - Open Redirect

```java
// VULNERABLE: Unvalidated redirect
@GetMapping("/redirect")
public void redirect(@RequestParam String url, HttpServletResponse response) {
    response.sendRedirect(url);  // Open redirect!
}

// VULNERABLE: Partial validation
@GetMapping("/redirect")
public String redirect(@RequestParam String next) {
    if (next.startsWith("/")) {
        return "redirect:" + next;  // //evil.com bypasses this!
    }
    return "redirect:/home";
}
```

### GOOD - Safe Redirect Handling

```java
// SAFE: Allowlist of redirect destinations
private static final Set<String> ALLOWED_REDIRECTS = Set.of(
    "/home", "/dashboard", "/profile", "/settings"
);

@GetMapping("/redirect")
public String redirect(@RequestParam String next) {
    if (ALLOWED_REDIRECTS.contains(next)) {
        return "redirect:" + next;
    }
    return "redirect:/home";
}

// SAFE: Validate same-origin redirect
@GetMapping("/redirect")
public void redirect(@RequestParam String url, HttpServletRequest request,
                     HttpServletResponse response) throws IOException {
    URI uri = URI.create(url);
    if (uri.getHost() != null &&
        !uri.getHost().equals(request.getServerName())) {
        response.sendRedirect("/home");  // Reject external redirects
        return;
    }
    // Normalize and validate path
    String path = uri.normalize().getPath();
    if (path.startsWith("/") && !path.startsWith("//")) {
        response.sendRedirect(path);
    } else {
        response.sendRedirect("/home");
    }
}
```

## Query Parameter Validation

### BAD - Unvalidated Query Parameters

```java
// VULNERABLE: No validation on pagination
@GetMapping("/items")
public List<Item> getItems(@RequestParam int page, @RequestParam int size) {
    return itemRepository.findAll(PageRequest.of(page, size));  // size=1000000?
}

// VULNERABLE: No validation on sort parameter
@GetMapping("/items")
public List<Item> getItems(@RequestParam String sortBy) {
    return itemRepository.findAll(Sort.by(sortBy));  // SQL injection via sort!
}
```

### GOOD - Validated Query Parameters

```java
// SAFE: Bounded pagination
@GetMapping("/items")
public List<Item> getItems(
        @RequestParam(defaultValue = "0") @Min(0) int page,
        @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
    return itemRepository.findAll(PageRequest.of(page, size));
}

// SAFE: Allowlist for sort fields
private static final Set<String> ALLOWED_SORT_FIELDS = Set.of("name", "createdAt", "price");

@GetMapping("/items")
public List<Item> getItems(@RequestParam(defaultValue = "createdAt") String sortBy) {
    if (!ALLOWED_SORT_FIELDS.contains(sortBy)) {
        sortBy = "createdAt";
    }
    return itemRepository.findAll(Sort.by(sortBy));
}
```

## Quick Reference

| Vulnerability | BAD | GOOD |
|--------------|-----|------|
| Missing validation | No annotations | `@Valid`, `@NotBlank`, `@Size`, etc. |
| File upload | Trust filename/content-type | Generate filename, check magic bytes |
| Mass assignment | Bind all fields | Separate DTOs, explicit mapping |
| Open redirect | `sendRedirect(userUrl)` | Allowlist or same-origin check |
| Pagination | Unlimited size | `@Max(100)` on size parameter |
| Sort injection | User-controlled sort | Allowlist of sort fields |
