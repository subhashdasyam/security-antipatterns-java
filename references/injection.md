# Injection Vulnerabilities

**CWE:** CWE-89 (SQL), CWE-78 (OS Command), CWE-90 (LDAP), CWE-643 (XPath)
**OWASP:** A05:2025 Injection

## SQL Injection (CWE-89)

### BAD - String Concatenation in SQL

```java
// VULNERABLE: String concatenation in raw SQL
public User getUser(String email) {
    String query = "SELECT * FROM users WHERE email = '" + email + "'";
    Statement stmt = conn.createStatement();
    return stmt.executeQuery(query);  // SQL injection!
}

// VULNERABLE: String.format in SQL
String query = String.format("SELECT * FROM users WHERE id = %s", userId);

// VULNERABLE: StringBuilder in SQL
StringBuilder sb = new StringBuilder("SELECT * FROM users WHERE name = '");
sb.append(username).append("'");
stmt.executeQuery(sb.toString());
```

### GOOD - Parameterized Queries

```java
// SAFE: PreparedStatement with placeholders
public User getUser(String email) {
    String query = "SELECT * FROM users WHERE email = ?";
    PreparedStatement pstmt = conn.prepareStatement(query);
    pstmt.setString(1, email);
    return pstmt.executeQuery();
}

// SAFE: JPA with named parameters
@Query("SELECT u FROM User u WHERE u.email = :email")
User findByEmail(@Param("email") String email);

// SAFE: Spring Data JPA derived query
User findByEmail(String email);

// SAFE: Hibernate Criteria API
CriteriaBuilder cb = session.getCriteriaBuilder();
CriteriaQuery<User> cq = cb.createQuery(User.class);
Root<User> root = cq.from(User.class);
cq.where(cb.equal(root.get("email"), email));
```

## JPQL/HQL Injection

### BAD - String Concatenation in JPQL

```java
// VULNERABLE: String concatenation in JPQL
String jpql = "SELECT u FROM User u WHERE u.name = '" + name + "'";
Query query = em.createQuery(jpql);

// VULNERABLE: HQL with concatenation
String hql = "FROM User WHERE role = '" + role + "'";
session.createQuery(hql);
```

### GOOD - Named Parameters in JPQL/HQL

```java
// SAFE: JPQL with named parameters
String jpql = "SELECT u FROM User u WHERE u.name = :name";
Query query = em.createQuery(jpql);
query.setParameter("name", name);

// SAFE: HQL with positional parameters
String hql = "FROM User WHERE role = ?1";
session.createQuery(hql).setParameter(1, role);

// SAFE: Criteria API (type-safe)
CriteriaBuilder cb = em.getCriteriaBuilder();
CriteriaQuery<User> cq = cb.createQuery(User.class);
Root<User> user = cq.from(User.class);
cq.where(cb.equal(user.get("name"), name));
```

## Command Injection (CWE-78)

### BAD - Runtime.exec with User Input

```java
// VULNERABLE: Runtime.exec with string concatenation
public void listDirectory(String path) {
    Runtime.getRuntime().exec("ls " + path);  // Command injection!
}

// VULNERABLE: ProcessBuilder with shell
ProcessBuilder pb = new ProcessBuilder("sh", "-c", "ls " + userInput);

// VULNERABLE: String array but concatenated command
String[] cmd = {"/bin/sh", "-c", "grep " + pattern + " " + filename};
Runtime.getRuntime().exec(cmd);
```

### GOOD - ProcessBuilder with Argument List

```java
// SAFE: ProcessBuilder with separate arguments
public void listDirectory(String path) {
    ProcessBuilder pb = new ProcessBuilder("ls", "-la", path);
    pb.directory(new File("/safe/base/path"));
    Process p = pb.start();
}

// SAFE: Avoid shell entirely, use Java APIs
public List<String> listDirectory(Path path) {
    return Files.list(path)
        .map(Path::getFileName)
        .map(Path::toString)
        .collect(Collectors.toList());
}

// SAFE: If shell needed, validate and allowlist
public void runCommand(String command) {
    Set<String> allowedCommands = Set.of("status", "version", "health");
    if (!allowedCommands.contains(command)) {
        throw new IllegalArgumentException("Command not allowed");
    }
    new ProcessBuilder("myapp", command).start();
}
```

## LDAP Injection (CWE-90)

### BAD - Unescaped LDAP Filters

```java
// VULNERABLE: Direct string interpolation
String filter = "(uid=" + username + ")";
NamingEnumeration<SearchResult> results = ctx.search("dc=example,dc=com", filter, controls);

// VULNERABLE: String.format
String filter = String.format("(&(uid=%s)(objectClass=person))", username);
```

### GOOD - Escaped LDAP Queries

```java
// SAFE: Use Spring LDAP LdapEncoder
import org.springframework.ldap.support.LdapEncoder;

String safeUsername = LdapEncoder.filterEncode(username);
String filter = "(uid=" + safeUsername + ")";

// SAFE: Use Spring LdapQueryBuilder
import static org.springframework.ldap.query.LdapQueryBuilder.query;

LdapQuery ldapQuery = query()
    .where("uid").is(username)
    .and("objectClass").is("person");
ldapTemplate.search(ldapQuery, attributesMapper);

// SAFE: Manual escaping if Spring not available
public static String escapeLdapFilter(String input) {
    return input.replace("\\", "\\5c")
                .replace("*", "\\2a")
                .replace("(", "\\28")
                .replace(")", "\\29")
                .replace("\0", "\\00");
}
```

## XPath Injection (CWE-643)

### BAD - Unescaped XPath Queries

```java
// VULNERABLE: String concatenation in XPath
String xpath = "//users/user[@name='" + username + "']";
XPath xPath = XPathFactory.newInstance().newXPath();
NodeList nodes = (NodeList) xPath.evaluate(xpath, doc, XPathConstants.NODESET);
```

### GOOD - Parameterized XPath

```java
// SAFE: Use XPath variables
XPath xPath = XPathFactory.newInstance().newXPath();
xPath.setXPathVariableResolver(variableName -> {
    if ("username".equals(variableName.getLocalPart())) {
        return username;
    }
    return null;
});
String xpath = "//users/user[@name=$username]";
NodeList nodes = (NodeList) xPath.evaluate(xpath, doc, XPathConstants.NODESET);

// SAFE: Validate input against allowlist
if (!username.matches("[a-zA-Z0-9_]+")) {
    throw new IllegalArgumentException("Invalid username format");
}
```

## Quick Reference

| Attack | Pattern to Avoid | Secure Alternative |
|--------|------------------|-------------------|
| SQL Injection | String concat/format in SQL | `PreparedStatement`, JPA named params |
| JPQL/HQL Injection | String concat in JPQL/HQL | Named parameters (`:param`), Criteria API |
| Command Injection | `Runtime.exec(string)`, shell=true | `ProcessBuilder` with argument list |
| LDAP Injection | Unescaped filter strings | `LdapEncoder.filterEncode()`, LdapQueryBuilder |
| XPath Injection | String concat in XPath | XPath variables, input validation |
