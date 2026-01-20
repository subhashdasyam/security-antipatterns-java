# Cryptography and Secrets Management

**CWE:** CWE-327 (Use of Broken Crypto), CWE-798 (Hardcoded Credentials), CWE-916 (Insufficient Password Hashing)
**OWASP:** A04:2025 Cryptographic Failures

## Password Hashing

### BAD - Weak Password Hashing

```java
// VULNERABLE: Plain text storage
user.setPassword(plainPassword);

// VULNERABLE: MD5 hashing
MessageDigest md = MessageDigest.getInstance("MD5");
String hash = new String(md.digest(password.getBytes()));

// VULNERABLE: SHA-1 hashing
MessageDigest sha = MessageDigest.getInstance("SHA-1");
String hash = Base64.getEncoder().encodeToString(sha.digest(password.getBytes()));

// VULNERABLE: SHA-256 without salt (rainbow table vulnerable)
MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
String hash = Hex.encodeHexString(sha256.digest(password.getBytes()));

// VULNERABLE: Single iteration hashing
String hash = sha256(salt + password);  // Too fast to brute-force
```

### GOOD - Secure Password Hashing

```java
// SAFE: BCrypt (Spring Security default)
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

@Bean
public PasswordEncoder passwordEncoder() {
    return new BCryptPasswordEncoder(12);  // Work factor 12
}

// Usage
String hash = passwordEncoder.encode(plainPassword);
boolean matches = passwordEncoder.matches(plainPassword, hash);

// SAFE: Argon2 (recommended for new applications)
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;

@Bean
public PasswordEncoder passwordEncoder() {
    return new Argon2PasswordEncoder(
        16,      // salt length
        32,      // hash length
        1,       // parallelism
        65536,   // memory (64 MB)
        3        // iterations
    );
}

// SAFE: PBKDF2 (FIPS compliant)
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;

@Bean
public PasswordEncoder passwordEncoder() {
    return new Pbkdf2PasswordEncoder("", 16, 310000,
        Pbkdf2PasswordEncoder.SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA256);
}
```

## Random Number Generation

### BAD - Insecure Randomness

```java
// VULNERABLE: java.util.Random for security purposes
Random random = new Random();
String token = String.valueOf(random.nextLong());  // Predictable!

// VULNERABLE: Seeded with predictable value
Random random = new Random(System.currentTimeMillis());  // Can be guessed

// VULNERABLE: Math.random() for tokens
double token = Math.random();

// VULNERABLE: Using Random for password reset tokens
String resetToken = Long.toHexString(new Random().nextLong());
```

### GOOD - Cryptographically Secure Randomness

```java
// SAFE: SecureRandom for all security-sensitive randomness
import java.security.SecureRandom;

SecureRandom secureRandom = new SecureRandom();

// Generate secure token
byte[] tokenBytes = new byte[32];
secureRandom.nextBytes(tokenBytes);
String token = Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes);

// Generate secure session ID
public String generateSessionId() {
    byte[] bytes = new byte[32];
    secureRandom.nextBytes(bytes);
    return Hex.encodeHexString(bytes);
}

// SAFE: Java 17+ RandomGenerator API
import java.security.SecureRandom;
import java.util.random.RandomGenerator;

RandomGenerator rng = SecureRandom.getInstanceStrong();
long secureValue = rng.nextLong();

// SAFE: UUID for identifiers (uses SecureRandom internally)
String id = UUID.randomUUID().toString();
```

## Encryption

### BAD - Weak Encryption

```java
// VULNERABLE: DES (56-bit key, easily broken)
Cipher cipher = Cipher.getInstance("DES");

// VULNERABLE: ECB mode (patterns visible)
Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");

// VULNERABLE: Hardcoded encryption key
private static final byte[] KEY = "mysecretkey12345".getBytes();

// VULNERABLE: Reusing IV
byte[] iv = "1234567890123456".getBytes();  // Static IV!
```

### GOOD - Secure Encryption

```java
// SAFE: AES-GCM (authenticated encryption)
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public class SecureEncryption {
    private static final int GCM_IV_LENGTH = 12;
    private static final int GCM_TAG_LENGTH = 128;

    public byte[] encrypt(byte[] plaintext, SecretKey key) throws Exception {
        // Generate random IV for each encryption
        byte[] iv = new byte[GCM_IV_LENGTH];
        SecureRandom.getInstanceStrong().nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
        byte[] ciphertext = cipher.doFinal(plaintext);

        // Prepend IV to ciphertext
        byte[] result = new byte[iv.length + ciphertext.length];
        System.arraycopy(iv, 0, result, 0, iv.length);
        System.arraycopy(ciphertext, 0, result, iv.length, ciphertext.length);
        return result;
    }

    public byte[] decrypt(byte[] ciphertextWithIv, SecretKey key) throws Exception {
        // Extract IV from beginning
        byte[] iv = Arrays.copyOfRange(ciphertextWithIv, 0, GCM_IV_LENGTH);
        byte[] ciphertext = Arrays.copyOfRange(ciphertextWithIv, GCM_IV_LENGTH, ciphertextWithIv.length);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_LENGTH, iv));
        return cipher.doFinal(ciphertext);
    }

    public static SecretKey generateKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);  // 256-bit key
        return keyGen.generateKey();
    }
}
```

## Secrets Management

### BAD - Hardcoded Secrets

```java
// VULNERABLE: Hardcoded API key
private static final String API_KEY = "sk_live_abc123xyz";

// VULNERABLE: Hardcoded database password
String url = "jdbc:mysql://localhost/db?user=root&password=admin123";

// VULNERABLE: Secrets in properties file committed to git
# application.properties
api.secret=my-secret-key
db.password=password123

// VULNERABLE: Hardcoded in annotations
@Value("sk_test_hardcoded_key")
private String stripeKey;
```

### GOOD - Secure Secrets Management

```java
// SAFE: Environment variables
String apiKey = System.getenv("API_KEY");
if (apiKey == null || apiKey.isBlank()) {
    throw new IllegalStateException("API_KEY environment variable not set");
}

// SAFE: Spring externalized configuration
@Value("${api.key}")
private String apiKey;

// application.properties (reference env var)
api.key=${API_KEY}

// SAFE: Spring Cloud Config / Vault integration
@Configuration
@EnableConfigurationProperties
public class VaultConfig {
    @Bean
    public VaultTemplate vaultTemplate(VaultEndpoint endpoint) {
        return new VaultTemplate(endpoint, new TokenAuthentication("token"));
    }
}

// SAFE: AWS Secrets Manager
public String getSecret(String secretName) {
    SecretsManagerClient client = SecretsManagerClient.create();
    GetSecretValueRequest request = GetSecretValueRequest.builder()
        .secretId(secretName)
        .build();
    return client.getSecretValue(request).secretString();
}

// SAFE: Use char[] for passwords (can be cleared)
public void authenticate(char[] password) {
    try {
        // Use password
        boolean valid = verifyPassword(password);
    } finally {
        // Clear password from memory
        Arrays.fill(password, '\0');
    }
}
```

## Key Derivation

### BAD - Weak Key Derivation

```java
// VULNERABLE: Direct use of password as key
SecretKeySpec key = new SecretKeySpec(password.getBytes(), "AES");

// VULNERABLE: Simple hash for key derivation
byte[] key = MessageDigest.getInstance("SHA-256").digest(password.getBytes());
```

### GOOD - Secure Key Derivation

```java
// SAFE: PBKDF2 for deriving key from password
public SecretKey deriveKey(char[] password, byte[] salt) throws Exception {
    SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    KeySpec spec = new PBEKeySpec(password, salt, 310000, 256);  // 310K iterations
    byte[] keyBytes = factory.generateSecret(spec).getEncoded();
    return new SecretKeySpec(keyBytes, "AES");
}

// SAFE: Generate random salt for each password
public byte[] generateSalt() {
    byte[] salt = new byte[16];
    SecureRandom.getInstanceStrong().nextBytes(salt);
    return salt;
}
```

## Digital Signatures

### BAD - Weak Signature Algorithms

```java
// VULNERABLE: MD5 or SHA-1 based signatures
Signature sig = Signature.getInstance("MD5withRSA");
Signature sig = Signature.getInstance("SHA1withRSA");

// VULNERABLE: Short RSA key
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
keyGen.initialize(1024);  // Too short!
```

### GOOD - Secure Digital Signatures

```java
// SAFE: SHA-256 or stronger with RSA
Signature signature = Signature.getInstance("SHA256withRSA");

// SAFE: RSA with adequate key size
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
keyGen.initialize(2048);  // Minimum 2048, prefer 4096
KeyPair keyPair = keyGen.generateKeyPair();

// SAFE: ECDSA for better performance
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");
keyGen.initialize(new ECGenParameterSpec("secp256r1"));
Signature signature = Signature.getInstance("SHA256withECDSA");
```

## Quick Reference

| Purpose | BAD | GOOD |
|---------|-----|------|
| Password hashing | MD5, SHA-1, plain SHA-256 | BCrypt, Argon2, PBKDF2 |
| Random tokens | `java.util.Random` | `SecureRandom` |
| Encryption | DES, AES/ECB | AES-256-GCM |
| API keys | Hardcoded in source | Environment variables, Vault |
| Key derivation | Direct password as key | PBKDF2 with high iterations |
| Signatures | MD5withRSA, SHA1withRSA | SHA256withRSA (2048+ bit key) |
| Password storage | `String` | `char[]` (cleared after use) |
