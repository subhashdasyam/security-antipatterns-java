# File Operations Security

**CWE:** CWE-22 (Path Traversal), CWE-377 (Insecure Temp File), CWE-73 (External Control of File Name)
**OWASP:** A01:2025 Broken Access Control

## Path Traversal (CWE-22)

### BAD - Unvalidated File Paths

```java
// VULNERABLE: Direct path concatenation
@GetMapping("/files/{filename}")
public Resource getFile(@PathVariable String filename) {
    Path path = Paths.get("/uploads/" + filename);  // ../../../etc/passwd
    return new FileSystemResource(path);
}

// VULNERABLE: Using java.io.File with user input
public void readFile(String userPath) {
    File file = new File("/data/" + userPath);  // Path traversal!
    FileInputStream fis = new FileInputStream(file);
}

// VULNERABLE: Incomplete validation
public Path resolvePath(String filename) {
    if (filename.contains("..")) {
        throw new SecurityException("Invalid path");
    }
    // Can bypass with ..%2F or encoded sequences
    return Paths.get("/uploads/" + filename);
}

// VULNERABLE: URL decoding after validation
String decoded = URLDecoder.decode(filename, StandardCharsets.UTF_8);
// Attacker sends %2e%2e%2f which decodes to ../
```

### GOOD - Safe Path Resolution

```java
// SAFE: Normalize and verify path stays within base directory
@GetMapping("/files/{filename}")
public Resource getFile(@PathVariable String filename) {
    Path basePath = Paths.get("/uploads").toAbsolutePath().normalize();
    Path filePath = basePath.resolve(filename).normalize();

    // Verify resolved path is within base directory
    if (!filePath.startsWith(basePath)) {
        throw new SecurityException("Path traversal attempt detected");
    }

    if (!Files.exists(filePath) || !Files.isRegularFile(filePath)) {
        throw new NotFoundException("File not found");
    }

    return new FileSystemResource(filePath);
}

// SAFE: Utility method for safe path resolution
public class PathValidator {
    public static Path safeResolve(Path basePath, String userInput) {
        // Normalize base path
        Path normalizedBase = basePath.toAbsolutePath().normalize();

        // Resolve user input and normalize
        Path resolved = normalizedBase.resolve(userInput).normalize();

        // Verify it's within base
        if (!resolved.startsWith(normalizedBase)) {
            throw new SecurityException("Invalid path: " + userInput);
        }

        return resolved;
    }
}

// SAFE: Use allowlist for file names
private static final Pattern SAFE_FILENAME = Pattern.compile("^[a-zA-Z0-9._-]+$");

public Path getFilePath(String filename) {
    if (!SAFE_FILENAME.matcher(filename).matches()) {
        throw new IllegalArgumentException("Invalid filename");
    }
    return uploadDir.resolve(filename);
}

// SAFE: Map user input to internal identifiers
@GetMapping("/documents/{docId}")
public Resource getDocument(@PathVariable String docId) {
    // Look up actual filename from database using ID
    Document doc = documentRepository.findById(docId)
        .orElseThrow(() -> new NotFoundException("Document not found"));
    return new FileSystemResource(doc.getStoragePath());
}
```

## Temporary File Security (CWE-377)

### BAD - Insecure Temp File Creation

```java
// VULNERABLE: Predictable temp file name
File tempFile = new File("/tmp/upload_" + userId + ".tmp");

// VULNERABLE: File.createTempFile with default permissions
File tempFile = File.createTempFile("upload", ".tmp");
// Default permissions may be world-readable!

// VULNERABLE: Race condition between check and use
File tempFile = File.createTempFile("data", ".tmp");
if (!tempFile.exists()) {  // TOCTOU race condition
    tempFile.createNewFile();
}

// VULNERABLE: Temp file not deleted
File tempFile = File.createTempFile("process", ".tmp");
// Process file...
// No deletion - accumulates over time
```

### GOOD - Secure Temp File Handling

```java
// SAFE: NIO.2 with restrictive permissions (Java 7+)
Path tempFile = Files.createTempFile("upload", ".tmp",
    PosixFilePermissions.asFileAttribute(
        PosixFilePermissions.fromString("rw-------")  // Owner only
    )
);

// SAFE: Try-with-resources for automatic cleanup
try {
    Path tempFile = Files.createTempFile("process", ".tmp");
    try {
        // Process file
        processFile(tempFile);
    } finally {
        Files.deleteIfExists(tempFile);
    }
} catch (IOException e) {
    log.error("Failed to process temp file", e);
}

// SAFE: Use temp directory with restrictive permissions
Path secureTempDir = Files.createTempDirectory("myapp_",
    PosixFilePermissions.asFileAttribute(
        PosixFilePermissions.fromString("rwx------")
    )
);

// SAFE: Register for deletion on JVM exit (backup)
Path tempFile = Files.createTempFile("data", ".tmp");
tempFile.toFile().deleteOnExit();

// SAFE: Use try-with-resources pattern
public void processUpload(InputStream input) throws IOException {
    Path tempFile = Files.createTempFile("upload", ".tmp");
    try {
        Files.copy(input, tempFile, StandardCopyOption.REPLACE_EXISTING);
        // Process the file
        validateAndStore(tempFile);
    } finally {
        Files.deleteIfExists(tempFile);
    }
}
```

## Zip Slip Vulnerability

### BAD - Unsafe Archive Extraction

```java
// VULNERABLE: Zip Slip - no path validation during extraction
public void extractZip(ZipFile zipFile, Path destDir) throws IOException {
    Enumeration<? extends ZipEntry> entries = zipFile.entries();
    while (entries.hasMoreElements()) {
        ZipEntry entry = entries.nextElement();
        Path entryPath = destDir.resolve(entry.getName());  // Can escape destDir!
        if (entry.isDirectory()) {
            Files.createDirectories(entryPath);
        } else {
            Files.copy(zipFile.getInputStream(entry), entryPath);
        }
    }
}
```

### GOOD - Safe Archive Extraction

```java
// SAFE: Validate each entry path during extraction
public void extractZip(ZipFile zipFile, Path destDir) throws IOException {
    Path normalizedDest = destDir.toAbsolutePath().normalize();

    Enumeration<? extends ZipEntry> entries = zipFile.entries();
    while (entries.hasMoreElements()) {
        ZipEntry entry = entries.nextElement();
        Path entryPath = normalizedDest.resolve(entry.getName()).normalize();

        // Validate entry stays within destination
        if (!entryPath.startsWith(normalizedDest)) {
            throw new SecurityException("Zip Slip detected: " + entry.getName());
        }

        if (entry.isDirectory()) {
            Files.createDirectories(entryPath);
        } else {
            // Ensure parent directories exist
            Files.createDirectories(entryPath.getParent());
            try (InputStream is = zipFile.getInputStream(entry)) {
                Files.copy(is, entryPath, StandardCopyOption.REPLACE_EXISTING);
            }
        }
    }
}

// SAFE: Utility method for zip extraction
public static Path safeZipEntryPath(Path destDir, ZipEntry entry) {
    Path destPath = destDir.resolve(entry.getName()).normalize();
    if (!destPath.startsWith(destDir.normalize())) {
        throw new SecurityException("Entry outside target dir: " + entry.getName());
    }
    return destPath;
}
```

## Symbolic Link Attacks

### BAD - Following Symlinks Blindly

```java
// VULNERABLE: Following symlinks without validation
public void processFile(Path filePath) throws IOException {
    // Attacker creates symlink: userfile -> /etc/passwd
    byte[] content = Files.readAllBytes(filePath);  // Reads /etc/passwd!
}

// VULNERABLE: Deleting through symlinks
public void deleteUserFile(Path filePath) throws IOException {
    Files.delete(filePath);  // Could delete system file via symlink
}
```

### GOOD - Safe Symlink Handling

```java
// SAFE: Check for symlinks before processing
public void processFile(Path filePath) throws IOException {
    // Reject symlinks
    if (Files.isSymbolicLink(filePath)) {
        throw new SecurityException("Symbolic links not allowed");
    }
    byte[] content = Files.readAllBytes(filePath);
}

// SAFE: Use NOFOLLOW_LINKS option
public void deleteUserFile(Path filePath) throws IOException {
    // Delete the symlink itself, not the target
    Files.delete(filePath);

    // Or check real path
    Path realPath = filePath.toRealPath();
    if (!realPath.startsWith(allowedDirectory)) {
        throw new SecurityException("File outside allowed directory");
    }
    Files.delete(realPath);
}

// SAFE: Use LinkOption.NOFOLLOW_LINKS for attributes
BasicFileAttributes attrs = Files.readAttributes(
    filePath,
    BasicFileAttributes.class,
    LinkOption.NOFOLLOW_LINKS
);
if (attrs.isSymbolicLink()) {
    throw new SecurityException("Symlinks not allowed");
}
```

## File Permission Validation

### BAD - Ignoring File Permissions

```java
// VULNERABLE: Creating files with default permissions
Files.write(configPath, configData.getBytes());  // May be world-readable

// VULNERABLE: Not checking permissions before reading sensitive files
public Properties loadConfig(Path configPath) throws IOException {
    Properties props = new Properties();
    props.load(Files.newInputStream(configPath));  // No permission check
    return props;
}
```

### GOOD - Secure File Permissions

```java
// SAFE: Set restrictive permissions on creation
public void writeSecureFile(Path path, byte[] data) throws IOException {
    Set<PosixFilePermission> perms = PosixFilePermissions.fromString("rw-------");
    FileAttribute<Set<PosixFilePermission>> attr =
        PosixFilePermissions.asFileAttribute(perms);

    Files.write(path, data,
        StandardOpenOption.CREATE,
        StandardOpenOption.TRUNCATE_EXISTING);
    Files.setPosixFilePermissions(path, perms);
}

// SAFE: Verify permissions before reading sensitive files
public Properties loadSecureConfig(Path configPath) throws IOException {
    // Check file permissions
    Set<PosixFilePermission> perms = Files.getPosixFilePermissions(configPath);
    if (perms.contains(PosixFilePermission.OTHERS_READ) ||
        perms.contains(PosixFilePermission.GROUP_READ)) {
        throw new SecurityException("Config file has insecure permissions");
    }

    Properties props = new Properties();
    props.load(Files.newInputStream(configPath));
    return props;
}
```

## Quick Reference

| Attack | BAD | GOOD |
|--------|-----|------|
| Path Traversal | `new File(base + userInput)` | `Path.resolve().normalize()` + `startsWith()` check |
| Insecure Temp | `File.createTempFile()` | `Files.createTempFile()` with `PosixFilePermissions` |
| Zip Slip | Extract without path validation | Validate each entry stays in target directory |
| Symlink Attack | Follow symlinks blindly | Check `Files.isSymbolicLink()` or use `NOFOLLOW_LINKS` |
| World-readable | Default permissions | Set explicit `rw-------` permissions |
