# Cross-Site Scripting (XSS) and Output Encoding

**CWE:** CWE-79 (Cross-site Scripting)
**OWASP:** A03:2025 Injection (XSS subcategory)

## JSP XSS Vulnerabilities

### BAD - Unescaped Output in JSP

```jsp
<%-- VULNERABLE: Expression language without escaping --%>
<p>Welcome, ${user.name}</p>

<%-- VULNERABLE: Scriptlet output --%>
<p>Search results for: <%= request.getParameter("query") %></p>

<%-- VULNERABLE: Direct bean property output --%>
<p>Comment: <jsp:getProperty name="comment" property="text"/></p>
```

### GOOD - Safe JSP Output

```jsp
<%-- SAFE: JSTL c:out tag (default escaping) --%>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<p>Welcome, <c:out value="${user.name}"/></p>

<%-- SAFE: fn:escapeXml function --%>
<%@ taglib prefix="fn" uri="http://java.sun.com/jsp/jstl/functions" %>
<p>Search results for: ${fn:escapeXml(param.query)}</p>

<%-- SAFE: OWASP Java Encoder --%>
<%@ page import="org.owasp.encoder.Encode" %>
<p>Comment: <%= Encode.forHtml(comment.getText()) %></p>

<%-- SAFE: Configure JSP to escape EL by default (web.xml) --%>
<%-- In web.xml:
<jsp-config>
  <jsp-property-group>
    <url-pattern>*.jsp</url-pattern>
    <el-ignored>false</el-ignored>
    <scripting-invalid>true</scripting-invalid>
  </jsp-property-group>
</jsp-config>
--%>
```

## Thymeleaf XSS Vulnerabilities

### BAD - Unescaped Output in Thymeleaf

```html
<!-- VULNERABLE: th:utext outputs unescaped HTML -->
<p th:utext="${userComment}">Comment</p>

<!-- VULNERABLE: Inline unescaped -->
<script th:inline="javascript">
    var data = [[${userData}]];  // Unescaped!
</script>

<!-- VULNERABLE: Fragment with unescaped content -->
<div th:replace="~{fragments :: content(${rawHtml})}"></div>
```

### GOOD - Safe Thymeleaf Output

```html
<!-- SAFE: th:text auto-escapes (default) -->
<p th:text="${userComment}">Comment</p>

<!-- SAFE: JavaScript inlining with proper escaping -->
<script th:inline="javascript">
    var data = /*[[${userData}]]*/ {};  // Escaped by default in inline
</script>

<!-- SAFE: Use th:attr for attribute values -->
<input type="text" th:attr="value=${userInput}"/>

<!-- SAFE: URL encoding for href -->
<a th:href="@{/search(q=${query})}">Search</a>

<!-- SAFE: If raw HTML needed, sanitize first -->
<p th:utext="${@htmlSanitizer.sanitize(userHtml)}">Content</p>
```

## Spring MVC Response Handling

### BAD - Unescaped Response Writing

```java
// VULNERABLE: Writing directly to response
@GetMapping("/greeting")
public void greeting(@RequestParam String name, HttpServletResponse response) throws IOException {
    response.getWriter().write("<p>Hello, " + name + "</p>");  // XSS!
}

// VULNERABLE: ResponseEntity with raw HTML
@GetMapping("/message")
public ResponseEntity<String> message(@RequestParam String content) {
    return ResponseEntity.ok("<div>" + content + "</div>");
}

// VULNERABLE: @ResponseBody without encoding
@GetMapping("/search")
@ResponseBody
public String search(@RequestParam String query) {
    return "Results for: " + query;
}
```

### GOOD - Safe Response Handling

```java
// SAFE: Use OWASP Java Encoder
import org.owasp.encoder.Encode;

@GetMapping("/greeting")
public void greeting(@RequestParam String name, HttpServletResponse response) throws IOException {
    response.setContentType("text/html;charset=UTF-8");
    response.getWriter().write("<p>Hello, " + Encode.forHtml(name) + "</p>");
}

// SAFE: Return JSON (no HTML context)
@GetMapping("/api/user")
@ResponseBody
public User getUser(@RequestParam Long id) {
    return userService.findById(id);  // Jackson auto-escapes
}

// SAFE: Use template engine (Thymeleaf/Freemarker)
@GetMapping("/greeting")
public String greeting(@RequestParam String name, Model model) {
    model.addAttribute("name", name);
    return "greeting";  // Uses th:text in template
}

// SAFE: Set Content-Type to prevent browser interpretation
@GetMapping("/data")
public ResponseEntity<String> data(@RequestParam String content) {
    return ResponseEntity.ok()
        .contentType(MediaType.TEXT_PLAIN)
        .body(content);
}
```

## Context-Specific Encoding

### OWASP Java Encoder Contexts

```java
import org.owasp.encoder.Encode;

// HTML body context
String htmlSafe = Encode.forHtml(userInput);

// HTML attribute context
String attrSafe = Encode.forHtmlAttribute(userInput);

// JavaScript string context
String jsSafe = Encode.forJavaScript(userInput);

// CSS string context
String cssSafe = Encode.forCssString(userInput);

// URL parameter context
String urlSafe = Encode.forUriComponent(userInput);

// XML content context
String xmlSafe = Encode.forXml(userInput);

// CDATA context
String cdataSafe = Encode.forCDATA(userInput);
```

## Content Security Policy Headers

### BAD - Missing or Weak CSP

```java
// VULNERABLE: No CSP header
@GetMapping("/page")
public String page() {
    return "page";
}

// WEAK: Overly permissive CSP
response.setHeader("Content-Security-Policy", "default-src *");
```

### GOOD - Strong CSP Configuration

```java
// SAFE: Spring Security CSP configuration
@Bean
public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
    http.headers(headers -> headers
        .contentSecurityPolicy(csp -> csp
            .policyDirectives("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
        )
        .xssProtection(xss -> xss.headerValue(XXssProtectionHeaderWriter.HeaderValue.ENABLED_MODE_BLOCK))
    );
    return http.build();
}

// SAFE: Manual CSP header with nonce
@GetMapping("/page")
public String page(HttpServletResponse response, Model model) {
    String nonce = generateSecureNonce();
    response.setHeader("Content-Security-Policy",
        "default-src 'self'; script-src 'self' 'nonce-" + nonce + "'");
    model.addAttribute("cspNonce", nonce);
    return "page";
}
```

## HTML Sanitization for Rich Text

### BAD - Accepting Raw HTML

```java
// VULNERABLE: Storing and displaying raw HTML
@PostMapping("/comment")
public void saveComment(@RequestBody String htmlComment) {
    commentRepository.save(new Comment(htmlComment));  // Stored XSS
}
```

### GOOD - Sanitize HTML Input

```java
// SAFE: Use OWASP Java HTML Sanitizer
import org.owasp.html.PolicyFactory;
import org.owasp.html.Sanitizers;

private static final PolicyFactory POLICY = Sanitizers.FORMATTING
    .and(Sanitizers.LINKS)
    .and(Sanitizers.BLOCKS);

@PostMapping("/comment")
public void saveComment(@RequestBody String htmlComment) {
    String safeHtml = POLICY.sanitize(htmlComment);
    commentRepository.save(new Comment(safeHtml));
}

// SAFE: Custom policy for specific needs
PolicyFactory policy = new HtmlPolicyBuilder()
    .allowElements("p", "b", "i", "em", "strong", "a")
    .allowUrlProtocols("https")
    .allowAttributes("href").onElements("a")
    .requireRelNofollowOnLinks()
    .toFactory();
```

## Quick Reference

| Context | BAD | GOOD |
|---------|-----|------|
| JSP output | `${user.name}`, `<%= value %>` | `<c:out value="${user.name}"/>`, `fn:escapeXml()` |
| Thymeleaf | `th:utext="${content}"` | `th:text="${content}"` |
| Response body | `writer.write(userInput)` | `Encode.forHtml(userInput)` |
| JavaScript | Direct interpolation | `Encode.forJavaScript()` |
| URL params | String concatenation | `Encode.forUriComponent()` |
| Rich text | Store raw HTML | OWASP Java HTML Sanitizer |
