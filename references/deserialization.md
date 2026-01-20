# Deserialization Vulnerabilities

**CWE:** CWE-502 (Deserialization of Untrusted Data), CWE-611 (XXE)
**OWASP:** A08:2025 Software or Data Integrity Failures

## Java Object Deserialization (CWE-502)

### BAD - ObjectInputStream on Untrusted Data

```java
// VULNERABLE: Deserializing untrusted data
public Object deserialize(byte[] data) {
    ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data));
    return ois.readObject();  // Remote code execution possible!
}

// VULNERABLE: Deserializing from network
public Object readFromSocket(Socket socket) {
    ObjectInputStream ois = new ObjectInputStream(socket.getInputStream());
    return ois.readObject();  // Attacker-controlled data!
}

// VULNERABLE: Deserializing uploaded file
public Object readUploadedObject(MultipartFile file) {
    ObjectInputStream ois = new ObjectInputStream(file.getInputStream());
    return ois.readObject();
}
```

### GOOD - Safe Alternatives

```java
// SAFE: Use JSON with Jackson and type validation
public User deserializeUser(String json) {
    ObjectMapper mapper = new ObjectMapper();
    // Disable polymorphic deserialization
    mapper.deactivateDefaultTyping();
    return mapper.readValue(json, User.class);
}

// SAFE: Use allowlist filter (Java 9+)
public Object safeDeserialize(byte[] data) throws Exception {
    ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(
        "com.myapp.dto.*;!*"  // Only allow specific packages
    );
    ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data));
    ois.setObjectInputFilter(filter);
    return ois.readObject();
}

// SAFE: Use record classes for DTOs (Java 16+)
public record UserDTO(String name, String email) {}

// SAFE: Validate before deserialization
public <T> T deserialize(String json, Class<T> clazz, Set<Class<?>> allowedTypes) {
    if (!allowedTypes.contains(clazz)) {
        throw new SecurityException("Type not allowed: " + clazz);
    }
    return objectMapper.readValue(json, clazz);
}
```

## XML External Entity (XXE) Injection (CWE-611)

### BAD - Unsafe XML Parsing

```java
// VULNERABLE: Default DocumentBuilder
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
DocumentBuilder builder = factory.newDocumentBuilder();
Document doc = builder.parse(xmlInputStream);  // XXE vulnerable!

// VULNERABLE: Default SAXParser
SAXParserFactory factory = SAXParserFactory.newInstance();
SAXParser parser = factory.newSAXParser();
parser.parse(xmlInputStream, handler);  // XXE vulnerable!

// VULNERABLE: Unmarshalling with JAXB
JAXBContext context = JAXBContext.newInstance(MyClass.class);
Unmarshaller unmarshaller = context.createUnmarshaller();
MyClass obj = (MyClass) unmarshaller.unmarshal(xmlSource);  // XXE if XMLStreamReader not secured
```

### GOOD - Secure XML Parsing

```java
// SAFE: DocumentBuilder with XXE protection
DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
factory.setXIncludeAware(false);
factory.setExpandEntityReferences(false);
DocumentBuilder builder = factory.newDocumentBuilder();
Document doc = builder.parse(xmlInputStream);

// SAFE: SAXParser with XXE protection
SAXParserFactory factory = SAXParserFactory.newInstance();
factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
SAXParser parser = factory.newSAXParser();

// SAFE: XMLInputFactory for StAX
XMLInputFactory factory = XMLInputFactory.newInstance();
factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
XMLStreamReader reader = factory.createXMLStreamReader(inputStream);

// SAFE: Utility method for secure parsing
public static DocumentBuilderFactory createSecureDocumentBuilderFactory() {
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    try {
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        factory.setXIncludeAware(false);
        factory.setExpandEntityReferences(false);
    } catch (ParserConfigurationException e) {
        throw new RuntimeException("Failed to configure secure XML parser", e);
    }
    return factory;
}
```

## YAML Deserialization

### BAD - Unsafe YAML Loading

```java
// VULNERABLE: SnakeYAML default constructor allows arbitrary types
Yaml yaml = new Yaml();
Object data = yaml.load(userInput);  // Code execution via !!java.lang.ProcessBuilder

// VULNERABLE: SnakeYAML with custom constructor but no restrictions
Yaml yaml = new Yaml(new Constructor(MyClass.class));
MyClass data = yaml.load(userInput);  // Still vulnerable to gadget chains
```

### GOOD - Safe YAML Parsing

```java
// SAFE: SnakeYAML with SafeConstructor (only basic types)
Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
Map<String, Object> data = yaml.load(userInput);

// SAFE: SnakeYAML 2.0+ with explicit type restrictions
LoaderOptions options = new LoaderOptions();
options.setTagInspector(tag -> false);  // Disable all custom tags
Yaml yaml = new Yaml(new SafeConstructor(options));

// SAFE: Use Jackson YAML with type safety
ObjectMapper yamlMapper = new ObjectMapper(new YAMLFactory());
yamlMapper.deactivateDefaultTyping();
Config config = yamlMapper.readValue(yamlContent, Config.class);
```

## Jackson JSON Deserialization

### BAD - Unsafe Jackson Configuration

```java
// VULNERABLE: Enabling default typing
ObjectMapper mapper = new ObjectMapper();
mapper.enableDefaultTyping();  // Allows arbitrary class instantiation!

// VULNERABLE: Polymorphic deserialization without restrictions
@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
public abstract class Event { }

// VULNERABLE: Deserializing to Object.class
Object data = mapper.readValue(json, Object.class);
```

### GOOD - Safe Jackson Configuration

```java
// SAFE: No default typing (default behavior)
ObjectMapper mapper = new ObjectMapper();
// Don't call enableDefaultTyping()

// SAFE: If polymorphism needed, use allowlist
ObjectMapper mapper = new ObjectMapper();
PolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder()
    .allowIfBaseType(Event.class)
    .allowIfSubType("com.myapp.events.")
    .build();
mapper.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL);

// SAFE: Use concrete types
User user = mapper.readValue(json, User.class);

// SAFE: Disable problematic features
ObjectMapper mapper = new ObjectMapper();
mapper.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, true);
mapper.setSerializationInclusion(JsonInclude.Include.NON_NULL);
```

## XStream Deserialization

### BAD - Unprotected XStream

```java
// VULNERABLE: Default XStream allows all types
XStream xstream = new XStream();
Object data = xstream.fromXML(userInput);  // Code execution!
```

### GOOD - Secure XStream Configuration

```java
// SAFE: XStream with security framework (1.4.7+)
XStream xstream = new XStream();
xstream.addPermission(NoTypePermission.NONE);  // Deny all
xstream.addPermission(NullPermission.NULL);
xstream.addPermission(PrimitiveTypePermission.PRIMITIVES);
xstream.allowTypes(new Class[] { User.class, Order.class });

// SAFE: XStream with allowlist
XStream xstream = new XStream();
XStream.setupDefaultSecurity(xstream);
xstream.allowTypes(new Class[] { MyDTO.class });
```

## Quick Reference

| Attack | Pattern to Avoid | Secure Alternative |
|--------|------------------|-------------------|
| Java Deserialization | `ObjectInputStream.readObject()` on untrusted | JSON with schema, ObjectInputFilter allowlist |
| XXE | Default XML parser configuration | Disable external entities and DTDs |
| YAML Injection | `new Yaml().load(untrusted)` | `SafeConstructor`, disable custom tags |
| Jackson Polymorphic | `enableDefaultTyping()` | `PolymorphicTypeValidator` allowlist |
| XStream | Default XStream on untrusted | `NoTypePermission.NONE` + explicit allowlist |
