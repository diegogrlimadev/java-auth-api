# 02. Setup do projeto

## Antes de começar

Java 21, Maven 3.9+ e Docker. Confira com `java -version`, `mvn -v` e `docker version`.

## Atualização do Spring Boot

O projeto está no Spring Boot 3.5.7. A linha 3.5 teve a última versão open source em junho de
2026 ([anúncio](https://spring.io/blog/2026/06/25/spring-boot-3-5-16-available-now/)), e um
sistema de autenticação novo não deve nascer sem correções de segurança. Este tutorial usa a
**4.2.1**. Como ainda não há código, a troca custa só o `pom.xml`. Na 4.x alguns starters
mudaram de nome (`web` virou `webmvc`), e o Jackson e o Testcontainers mudaram de pacote:
exemplos antigos da internet podem não compilar.

## Dependências

| Dependência | Para quê |
|---|---|
| `starter-security` | cadeia de filtros, hash de senha, cabeçalhos de segurança |
| `java-jwt` ([auth0/java-jwt](https://github.com/auth0/java-jwt)) | criar e validar o JWT |
| `bcprov-jdk18on` | implementação do Argon2 |
| `starter-flyway` + `flyway-database-postgresql` | migrations |
| `caffeine` | contadores com expiração para limitar tentativas |
| `testcontainers-*` | testes com um Postgres de verdade |

**Arquivo:** `pom.xml`

```xml
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
    <modelVersion>4.0.0</modelVersion>

    <parent>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-parent</artifactId>
        <version>4.2.1</version>
        <relativePath/>
    </parent>

    <groupId>com.diego</groupId>
    <artifactId>java-auth-api</artifactId>
    <version>0.0.1-SNAPSHOT</version>
    <name>java-auth-api</name>
    <description>API de autenticação (Spring Boot, Java 21)</description>

    <properties>
        <java.version>21</java.version>
        <java-jwt.version>4.6.2</java-jwt.version>
        <bouncycastle.version>1.87</bouncycastle.version>
    </properties>

    <dependencies>
        <!-- Web, validação, persistência e operação -->
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-webmvc</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-validation</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-data-jpa</artifactId>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-actuator</artifactId>
        </dependency>

        <!-- Segurança -->
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-security</artifactId>
        </dependency>
        <dependency>
            <groupId>com.auth0</groupId>
            <artifactId>java-jwt</artifactId>
            <version>${java-jwt.version}</version>
        </dependency>
        <!-- Exigido pelo Argon2PasswordEncoder -->
        <dependency>
            <groupId>org.bouncycastle</groupId>
            <artifactId>bcprov-jdk18on</artifactId>
            <version>${bouncycastle.version}</version>
        </dependency>
        <!-- Contadores com expiração para o limite de tentativas -->
        <dependency>
            <groupId>com.github.ben-manes.caffeine</groupId>
            <artifactId>caffeine</artifactId>
        </dependency>

        <!-- Banco -->
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-flyway</artifactId>
        </dependency>
        <dependency>
            <groupId>org.flywaydb</groupId>
            <artifactId>flyway-database-postgresql</artifactId>
        </dependency>
        <dependency>
            <groupId>org.postgresql</groupId>
            <artifactId>postgresql</artifactId>
            <scope>runtime</scope>
        </dependency>

        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-devtools</artifactId>
            <scope>runtime</scope>
            <optional>true</optional>
        </dependency>

        <!-- Testes -->
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-webmvc-test</artifactId>
            <scope>test</scope>
        </dependency>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-testcontainers</artifactId>
            <scope>test</scope>
        </dependency>
        <dependency>
            <groupId>org.testcontainers</groupId>
            <artifactId>testcontainers-junit-jupiter</artifactId>
            <scope>test</scope>
        </dependency>
        <dependency>
            <groupId>org.testcontainers</groupId>
            <artifactId>testcontainers-postgresql</artifactId>
            <scope>test</scope>
        </dependency>
    </dependencies>

    <build>
        <plugins>
            <plugin>
                <groupId>org.springframework.boot</groupId>
                <artifactId>spring-boot-maven-plugin</artifactId>
            </plugin>
        </plugins>
    </build>
</project>
```

## Configuração

**Arquivo:** `src/main/resources/application.yml`

```yaml
spring:
  application:
    name: java-auth-api
  config:
    # Só para desenvolvimento: lê o .env da pasta atual, se existir.
    import: optional:file:.env[.properties]
  datasource:
    url: jdbc:postgresql://${DB_HOST:localhost}:${DB_PORT:5432}/${DB_NAME:auth_db}
    username: ${DB_USER:postgres}
    password: ${DB_PASSWORD:postgres}
  web:
    locale: pt_BR              # mensagens de validação em português
    locale-resolver: fixed
    error:
      include-stacktrace: never  # o devtools mostraria o stack trace ao cliente
      include-message: never
  jpa:
    hibernate:
      ddl-auto: validate   # quem cria o schema é o Flyway
    open-in-view: false

server:
  port: 8080
  shutdown: graceful

management:
  endpoints:
    web:
      exposure:
        include: health

app:
  jwt:
    secret: ${JWT_SECRET}      # sem valor padrão: sem segredo, a aplicação não sobe
    issuer: java-auth-api
    audience: java-auth-api-clients
    access-token-ttl: 10m
  session:
    idle-timeout: 7d           # sem renovar por 7 dias, a sessão morre
    absolute-timeout: 30d      # mesmo renovando, dura no máximo 30 dias
  cookie:
    name: __Secure-refresh_token
    secure: true
  cors:
    allowed-origins: ${CORS_ALLOWED_ORIGINS:http://localhost:5173}
  rate-limit:
    requests-per-minute: 30    # por IP, nos endpoints públicos de autenticação
    login-failures: 5          # por IP + e-mail, a cada 15 minutos
    account-failures: 100      # consecutivas por conta; depois disso a senha é bloqueada
  password:
    check-compromised: true    # consulta o Have I Been Pwned (k-anonimato)
```

**Arquivo:** `src/main/resources/application-prod.yml`

```yaml
# Ativado com SPRING_PROFILES_ACTIVE=prod
spring:
  datasource:
    # Por padrão exige TLS com verificação do certificado do banco.
    url: jdbc:postgresql://${DB_HOST}:${DB_PORT:5432}/${DB_NAME}${DB_URL_PARAMS:?sslmode=verify-full}
    username: ${DB_USER}
    password: ${DB_PASSWORD}   # sem valores padrão em produção
    hikari:
      data-source-properties:
        connectTimeout: 10     # segundos; sem isso, um banco travado
        socketTimeout: 30      # prende as requisições indefinidamente
  # As migrations usam um usuário que pode alterar o schema; a aplicação, não.
  flyway:
    user: ${DB_MIGRATION_USER}
    password: ${DB_MIGRATION_PASSWORD}

server:
  # Use somente se a aplicação estiver atrás de um proxy que você controla e
  # que SOBRESCREVE os cabeçalhos X-Forwarded-*.
  forward-headers-strategy: native
```

Três linhas merecem atenção: `include-stacktrace: never` (sem ela, o devtools devolve o stack trace
ao cliente), `locale: pt_BR` (mensagens de validação em português) e o `DB_URL_PARAMS` do perfil
`prod`, que por padrão exige TLS verificado até o banco.

## O segredo do JWT

Quem tiver o `JWT_SECRET` consegue fabricar tokens de qualquer usuário. Por isso ele **não tem
valor padrão**, não entra no Git e é diferente em cada ambiente. Gere o seu e acrescente ao
`.env` (que já está no `.gitignore`):

```bash
printf '\nJWT_SECRET=%s\n' "$(openssl rand -base64 32)" >> .env
```

Em `.env.example`, deixe a variável vazia, só para documentar:

**Arquivo:** `.env.example`

```text
DB_HOST=localhost
DB_PORT=5432
DB_NAME=auth_db
DB_USER=postgres
DB_PASSWORD=postgres
# Gere com: openssl rand -base64 32
JWT_SECRET=
```

Acrescente o `.env.prod` (capítulo 10) ao `.gitignore`:

**Arquivo:** `.gitignore`

```text
target/
.env
.env.prod
.idea/
*.iml
.vscode/
.classpath
.project
.settings/
```

## Banco de desenvolvimento

O `docker-compose.yml` atual já serve. Uma melhoria recomendada é publicar a porta só na sua
máquina, trocando a linha de `ports` por `"127.0.0.1:${DB_PORT:-5432}:5432"`.

```bash
docker compose up -d
```

## Classes de base

**Arquivo:** `src/main/java/com/diego/authapi/JavaAuthApiApplication.java`

```java
package com.diego.authapi;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;
import org.springframework.scheduling.annotation.EnableScheduling;

// Excluímos o usuário em memória com senha aleatória que o Boot criaria.
@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
@ConfigurationPropertiesScan
@EnableScheduling
public class JavaAuthApiApplication {

    public static void main(String[] args) {
        SpringApplication.run(JavaAuthApiApplication.class, args);
    }
}
```

`AppProperties` reúne as configurações `app.*` e impede a aplicação de subir se faltar algo.

**Arquivo:** `src/main/java/com/diego/authapi/config/AppProperties.java`

```java
package com.diego.authapi.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
import java.util.List;

@Validated
@ConfigurationProperties(prefix = "app")
public record AppProperties(
        @Valid @NotNull Jwt jwt,
        @Valid @NotNull Session session,
        @Valid @NotNull Cookie cookie,
        @Valid @NotNull Cors cors,
        @Valid @NotNull RateLimit rateLimit
) {
    public record Jwt(@NotBlank String secret, @NotBlank String issuer,
                      @NotBlank String audience, @NotNull Duration accessTokenTtl) {
        @Override
        public String toString() {
            return "Jwt[secret=***]"; // nunca deixe o segredo ir parar em um log
        }
    }

    public record Session(@NotNull Duration idleTimeout, @NotNull Duration absoluteTimeout) {}

    public record Cookie(@NotBlank String name, boolean secure) {}

    public record Cors(@NotEmpty List<String> allowedOrigins) {}

    public record RateLimit(@Min(1) int requestsPerMinute, @Min(1) int loginFailures,
                            @Min(1) @Max(100) int accountFailures) {}
}
```

`SecurityBeans` define o hash (explicado no capítulo 04), a consulta de senhas vazadas e um
`Clock`, para que o tempo venha de um só lugar.

**Arquivo:** `src/main/java/com/diego/authapi/config/SecurityBeans.java`

```java
package com.diego.authapi.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.security.authentication.password.CompromisedPasswordChecker;
import org.springframework.security.authentication.password.CompromisedPasswordDecision;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.authentication.password.HaveIBeenPwnedRestApiPasswordChecker;
import org.springframework.web.client.RestClient;

import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.util.Map;

@Configuration
public class SecurityBeans {

    @Bean
    public PasswordEncoder passwordEncoder() {
        // saltLength=16, hashLength=32, parallelism=1, memory=19 MiB, iterations=2
        var argon2 = new Argon2PasswordEncoder(16, 32, 1, 19_456, 2);
        // Grava "{argon2id}$argon2id$..." e permite trocar de algoritmo no futuro.
        return new DelegatingPasswordEncoder("argon2id", Map.of("argon2id", argon2));
    }

    @Bean
    public CompromisedPasswordChecker compromisedPasswordChecker(
            @Value("${app.password.check-compromised:true}") boolean enabled) {
        if (!enabled) {
            return password -> new CompromisedPasswordDecision(false);
        }
        // Sem tempo limite, um serviço externo lento prenderia as requisições.
        var http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
        var requests = new JdkClientHttpRequestFactory(http);
        requests.setReadTimeout(Duration.ofSeconds(3));
        var checker = new HaveIBeenPwnedRestApiPasswordChecker();
        checker.setRestClient(RestClient.builder()
                .baseUrl("https://api.pwnedpasswords.com/range/")
                .requestFactory(requests)
                .build());
        return checker;
    }

    @Bean
    public Clock clock() {
        return Clock.systemUTC();
    }
}
```

## Ponto de verificação

```bash
mvn -q compile
```

Sem saída significa sucesso. O primeiro download de dependências demora.

Próximo: [03. Entidades, repositórios e erros](03_entidades_e_erros.md)
