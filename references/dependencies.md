# Dependency Security

**CWE:** CWE-1104 (Use of Unmaintained Third Party Components), CWE-1357 (Typosquatting)
**OWASP:** A03:2025 Software Supply Chain Failures

## Vulnerability Scanning

### BAD - No Dependency Scanning

```xml
<!-- VULNERABLE: No scanning configured, outdated dependencies -->
<dependencies>
    <!-- Log4j 2.14.1 - CVE-2021-44228 (Log4Shell) -->
    <dependency>
        <groupId>org.apache.logging.log4j</groupId>
        <artifactId>log4j-core</artifactId>
        <version>2.14.1</version>
    </dependency>

    <!-- Spring Framework 5.2.0 - multiple CVEs -->
    <dependency>
        <groupId>org.springframework</groupId>
        <artifactId>spring-core</artifactId>
        <version>5.2.0.RELEASE</version>
    </dependency>

    <!-- Jackson with polymorphic deserialization issues -->
    <dependency>
        <groupId>com.fasterxml.jackson.core</groupId>
        <artifactId>jackson-databind</artifactId>
        <version>2.9.8</version>
    </dependency>
</dependencies>
```

### GOOD - Automated Vulnerability Scanning

```xml
<!-- Maven: OWASP Dependency-Check Plugin -->
<plugin>
    <groupId>org.owasp</groupId>
    <artifactId>dependency-check-maven</artifactId>
    <version>9.0.0</version>
    <configuration>
        <failBuildOnCVSS>7</failBuildOnCVSS>
        <suppressionFile>dependency-check-suppressions.xml</suppressionFile>
    </configuration>
    <executions>
        <execution>
            <goals>
                <goal>check</goal>
            </goals>
        </execution>
    </executions>
</plugin>

<!-- Run: mvn dependency-check:check -->
```

```groovy
// Gradle: OWASP Dependency-Check Plugin
plugins {
    id 'org.owasp.dependencycheck' version '9.0.0'
}

dependencyCheck {
    failBuildOnCVSS = 7
    suppressionFile = 'dependency-check-suppressions.xml'
    analyzers {
        nodeEnabled = false  // Disable if not using Node
    }
}

// Run: ./gradlew dependencyCheckAnalyze
```

```yaml
# GitHub Actions workflow for dependency scanning
name: Security Scan
on: [push, pull_request]
jobs:
  dependency-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run OWASP Dependency Check
        uses: dependency-check/Dependency-Check_Action@main
        with:
          project: 'my-project'
          path: '.'
          format: 'HTML'
          args: '--failOnCVSS 7'
      - name: Upload report
        uses: actions/upload-artifact@v4
        with:
          name: dependency-check-report
          path: reports/
```

## Version Management

### BAD - Outdated or Unmanaged Versions

```xml
<!-- VULNERABLE: Hardcoded old versions scattered across pom.xml -->
<dependency>
    <groupId>org.apache.commons</groupId>
    <artifactId>commons-text</artifactId>
    <version>1.9</version>  <!-- CVE-2022-42889 - Text4Shell -->
</dependency>

<!-- VULNERABLE: Using version ranges that may pull vulnerable versions -->
<dependency>
    <groupId>com.example</groupId>
    <artifactId>library</artifactId>
    <version>[1.0,2.0)</version>  <!-- May get vulnerable 1.x versions -->
</dependency>

<!-- VULNERABLE: No version specified, relies on transitive -->
<dependency>
    <groupId>commons-collections</groupId>
    <artifactId>commons-collections</artifactId>
    <!-- Version managed elsewhere - may be outdated -->
</dependency>
```

### GOOD - Centralized Version Management

```xml
<!-- Maven: Use BOM (Bill of Materials) for consistent versions -->
<dependencyManagement>
    <dependencies>
        <!-- Spring Boot BOM manages Spring, Jackson, etc. -->
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-dependencies</artifactId>
            <version>3.2.0</version>
            <type>pom</type>
            <scope>import</scope>
        </dependency>
    </dependencies>
</dependencyManagement>

<!-- Explicit versions for security-critical libraries -->
<properties>
    <log4j2.version>2.22.0</log4j2.version>
    <jackson.version>2.16.0</jackson.version>
    <spring-security.version>6.2.0</spring-security.version>
</properties>

<!-- Override vulnerable transitive dependencies -->
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>org.yaml</groupId>
            <artifactId>snakeyaml</artifactId>
            <version>2.2</version>  <!-- Override older vulnerable version -->
        </dependency>
    </dependencies>
</dependencyManagement>
```

```groovy
// Gradle: Platform/BOM for version alignment
dependencies {
    implementation platform('org.springframework.boot:spring-boot-dependencies:3.2.0')
    implementation 'org.springframework.boot:spring-boot-starter-web'  // Version from BOM

    // Force specific version of transitive dependency
    implementation('org.yaml:snakeyaml') {
        version {
            strictly '2.2'
        }
    }
}

// Gradle: Version catalog (gradle/libs.versions.toml)
// [versions]
// spring-boot = "3.2.0"
// log4j = "2.22.0"
//
// [libraries]
// spring-boot-starter = { module = "org.springframework.boot:spring-boot-starter", version.ref = "spring-boot" }
```

## Typosquatting Prevention

### BAD - Not Verifying Dependencies

```xml
<!-- VULNERABLE: Typosquatted package names -->
<dependency>
    <!-- Real: org.springframework -->
    <groupId>org.springframe-work</groupId>  <!-- Typosquat! -->
    <artifactId>spring-core</artifactId>
    <version>5.3.0</version>
</dependency>

<dependency>
    <!-- Real: com.fasterxml.jackson.core -->
    <groupId>com.fasterxml.jackson</groupId>  <!-- Missing .core -->
    <artifactId>jackson-databind</artifactId>
    <version>2.15.0</version>
</dependency>
```

### GOOD - Verify Package Coordinates

```xml
<!-- SAFE: Verify packages against official documentation -->
<!-- Spring: https://spring.io/projects -->
<dependency>
    <groupId>org.springframework</groupId>
    <artifactId>spring-core</artifactId>
</dependency>

<!-- Jackson: https://github.com/FasterXML/jackson -->
<dependency>
    <groupId>com.fasterxml.jackson.core</groupId>
    <artifactId>jackson-databind</artifactId>
</dependency>

<!-- SAFE: Use repository manager with proxy/caching -->
<!-- settings.xml -->
<mirrors>
    <mirror>
        <id>internal-repo</id>
        <mirrorOf>*</mirrorOf>
        <url>https://nexus.company.com/repository/maven-public/</url>
    </mirror>
</mirrors>

<!-- SAFE: Configure allowed repositories -->
<repositories>
    <repository>
        <id>central</id>
        <url>https://repo.maven.apache.org/maven2</url>
        <releases><enabled>true</enabled></releases>
        <snapshots><enabled>false</enabled></snapshots>
    </repository>
    <!-- Don't add unknown repositories -->
</repositories>
```

## Lock Files and Reproducible Builds

### BAD - Non-Reproducible Builds

```xml
<!-- VULNERABLE: SNAPSHOT dependencies in production -->
<dependency>
    <groupId>com.internal</groupId>
    <artifactId>shared-lib</artifactId>
    <version>1.0-SNAPSHOT</version>  <!-- Changes unpredictably -->
</dependency>

<!-- VULNERABLE: Version ranges -->
<dependency>
    <groupId>com.example</groupId>
    <artifactId>library</artifactId>
    <version>[1.0,)</version>  <!-- Can change between builds -->
</dependency>
```

### GOOD - Reproducible Builds

```xml
<!-- Maven: Use exact versions -->
<dependency>
    <groupId>com.internal</groupId>
    <artifactId>shared-lib</artifactId>
    <version>1.0.5</version>  <!-- Exact version -->
</dependency>

<!-- Maven: Generate dependency lock file -->
<!-- mvn versions:lock-snapshots -->
<!-- mvn versions:resolve-ranges -->
```

```groovy
// Gradle: Enable dependency locking
dependencyLocking {
    lockAllConfigurations()
}

// Generate lock file: ./gradlew dependencies --write-locks
// Lock file: gradle.lockfile

// Gradle: Verify checksums
verification {
    verify {
        dependencies.all {
            checksum 'sha256'
        }
    }
}
```

## Known Vulnerable Libraries

### Critical Libraries to Keep Updated

```xml
<!-- Log4j 2 - CVE-2021-44228 (Log4Shell) - Minimum 2.17.1 -->
<dependency>
    <groupId>org.apache.logging.log4j</groupId>
    <artifactId>log4j-core</artifactId>
    <version>2.22.0</version>  <!-- Keep updated -->
</dependency>

<!-- Jackson - Regular CVEs - Keep on latest -->
<dependency>
    <groupId>com.fasterxml.jackson.core</groupId>
    <artifactId>jackson-databind</artifactId>
    <version>2.16.0</version>
</dependency>

<!-- Spring Framework - Spring4Shell CVE-2022-22965 - Minimum 5.3.18 -->
<dependency>
    <groupId>org.springframework</groupId>
    <artifactId>spring-webmvc</artifactId>
    <version>6.1.0</version>
</dependency>

<!-- Commons Text - CVE-2022-42889 (Text4Shell) - Minimum 1.10.0 -->
<dependency>
    <groupId>org.apache.commons</groupId>
    <artifactId>commons-text</artifactId>
    <version>1.11.0</version>
</dependency>

<!-- SnakeYAML - Multiple CVEs - Minimum 2.0 -->
<dependency>
    <groupId>org.yaml</groupId>
    <artifactId>snakeyaml</artifactId>
    <version>2.2</version>
</dependency>

<!-- Apache Commons Collections - Deserialization gadgets -->
<dependency>
    <groupId>org.apache.commons</groupId>
    <artifactId>commons-collections4</artifactId>
    <version>4.4</version>  <!-- Use 4.x, not 3.x -->
</dependency>
```

## Continuous Monitoring

### GOOD - Automated Security Updates

```yaml
# Dependabot configuration (.github/dependabot.yml)
version: 2
updates:
  - package-ecosystem: "maven"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 10
    labels:
      - "dependencies"
      - "security"
    reviewers:
      - "security-team"

# Renovate configuration (renovate.json)
{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": ["config:base", "security:openssf-scorecard"],
  "vulnerabilityAlerts": {
    "enabled": true,
    "labels": ["security"]
  },
  "packageRules": [
    {
      "matchUpdateTypes": ["patch", "minor"],
      "automerge": true
    }
  ]
}
```

## Quick Reference

| Issue | BAD | GOOD |
|-------|-----|------|
| Scanning | No scanning | OWASP Dependency-Check, Snyk |
| Versions | Hardcoded old versions | BOMs, version catalogs, regular updates |
| Typosquatting | Copy-paste coordinates | Verify against official docs |
| Reproducibility | SNAPSHOT, version ranges | Exact versions, lock files |
| Monitoring | Manual checks | Dependabot, Renovate |

## Commands Reference

```bash
# Maven dependency check
mvn dependency-check:check

# Maven show dependency tree
mvn dependency:tree

# Maven check for updates
mvn versions:display-dependency-updates

# Gradle dependency check
./gradlew dependencyCheckAnalyze

# Gradle show dependencies
./gradlew dependencies

# Gradle check for updates
./gradlew dependencyUpdates
```
