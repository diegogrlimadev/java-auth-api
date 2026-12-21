# 03. Entidades, repositórios e erros

## Usuário

A entidade não tem *setters* genéricos: só muda por métodos com intenção clara.

**Arquivo:** `src/main/java/com/diego/authapi/user/User.java`

```java
package com.diego.authapi.user;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "users")
public class User {

    @Id
    private UUID id;

    @Column(nullable = false, length = 100)
    private String name;

    @Column(nullable = false, length = 254)
    private String email;

    @Column(name = "password_hash", nullable = false)
    private String passwordHash;

    @Column(nullable = false)
    private boolean enabled;

    /** Falhas de senha consecutivas. Só é alterado pelas consultas do repositório. */
    @Column(name = "failed_login_count", nullable = false)
    private int failedLoginCount;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected User() {
    }

    public User(String name, String email, String passwordHash, Instant now) {
        this.id = UUID.randomUUID();
        this.name = name;
        this.email = email;
        this.passwordHash = passwordHash;
        this.enabled = true;
        this.createdAt = now;
        this.updatedAt = now;
    }

    public void changePassword(String newHash, Instant now) {
        this.passwordHash = newHash;
        this.updatedAt = now;
    }

    public UUID getId() { return id; }
    public String getName() { return name; }
    public String getEmail() { return email; }
    public String getPasswordHash() { return passwordHash; }
    public boolean isEnabled() { return enabled; }
    public Instant getCreatedAt() { return createdAt; }
}
```

Duas consultas do repositório existem por segurança e são usadas nos capítulos 04 e 06:
`findByIdForUpdate` (trava o usuário) e `reserveLoginAttempt` (conta a tentativa de forma atômica).

**Arquivo:** `src/main/java/com/diego/authapi/user/UserRepository.java`

```java
package com.diego.authapi.user;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends JpaRepository<User, UUID> {

    Optional<User> findByEmail(String email);

    boolean existsByEmail(String email);

    /** Serializa login e troca de senha do mesmo usuário. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.id = :id")
    Optional<User> findByIdForUpdate(@Param("id") UUID id);

    /**
     * Reserva uma tentativa de senha ANTES de conferi-la. É um único UPDATE, então
     * requisições paralelas não furam o limite. Devolve 0 se a conta está bloqueada.
     */
    @Transactional
    @Modifying
    @Query("""
            update User u set u.failedLoginCount = u.failedLoginCount + 1
            where u.id = :id and u.failedLoginCount < :max
            """)
    int reserveLoginAttempt(@Param("id") UUID id, @Param("max") int max);

    @Transactional
    @Modifying
    @Query("update User u set u.failedLoginCount = 0 where u.id = :id")
    void resetLoginAttempts(@Param("id") UUID id);
}
```

`Maria@Exemplo.com ` e `maria@exemplo.com` precisam ser a mesma conta:

**Arquivo:** `src/main/java/com/diego/authapi/user/Emails.java`

```java
package com.diego.authapi.user;

import java.util.Locale;

public final class Emails {

    private Emails() {
    }

    /** O mesmo e-mail precisa ter sempre a mesma forma no banco e na busca. */
    public static String normalize(String email) {
        return email.strip().toLowerCase(Locale.ROOT);
    }
}
```

## Sessão e refresh token

**Arquivo:** `src/main/java/com/diego/authapi/auth/AuthSession.java`

```java
package com.diego.authapi.auth;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "auth_sessions")
public class AuthSession {

    @Id
    private UUID id;

    @Column(name = "user_id", nullable = false)
    private UUID userId;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    protected AuthSession() {
    }

    public AuthSession(UUID userId, Instant now, Instant expiresAt) {
        this.id = UUID.randomUUID();
        this.userId = userId;
        this.createdAt = now;
        this.expiresAt = expiresAt;
    }

    public boolean isActive(Instant now) {
        return revokedAt == null && now.isBefore(expiresAt);
    }

    public void revoke(Instant now) {
        if (revokedAt == null) {
            revokedAt = now;
        }
    }

    public UUID getId() { return id; }
    public UUID getUserId() { return userId; }
    public Instant getExpiresAt() { return expiresAt; }
}
```

**Arquivo:** `src/main/java/com/diego/authapi/auth/RefreshToken.java`

```java
package com.diego.authapi.auth;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "refresh_tokens")
public class RefreshToken {

    @Id
    private UUID id;

    @Column(name = "session_id", nullable = false)
    private UUID sessionId;

    @JdbcTypeCode(SqlTypes.CHAR)
    @Column(name = "token_hash", nullable = false, length = 64)
    private String tokenHash;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "used_at")
    private Instant usedAt;

    protected RefreshToken() {
    }

    public RefreshToken(UUID sessionId, String tokenHash, Instant now, Instant expiresAt) {
        this.id = UUID.randomUUID();
        this.sessionId = sessionId;
        this.tokenHash = tokenHash;
        this.createdAt = now;
        this.expiresAt = expiresAt;
    }

    public boolean wasUsed() { return usedAt != null; }
    public boolean isExpired(Instant now) { return !now.isBefore(expiresAt); }
    public void markUsed(Instant now) { this.usedAt = now; }
    public UUID getSessionId() { return sessionId; }
}
```

`findByIdForUpdate` trava a linha da sessão até o fim da transação. O motivo aparece no
capítulo 06.

**Arquivo:** `src/main/java/com/diego/authapi/auth/SessionRepository.java`

```java
package com.diego.authapi.auth;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface SessionRepository extends JpaRepository<AuthSession, UUID> {

    /** SELECT ... FOR UPDATE: duas requisições não mexem na mesma sessão ao mesmo tempo. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select s from AuthSession s where s.id = :id")
    Optional<AuthSession> findByIdForUpdate(@Param("id") UUID id);

    /** Consulta feita a cada requisição autenticada. */
    @Query("""
            select count(s) > 0 from AuthSession s, User u
            where s.id = :sessionId and s.userId = :userId and u.id = s.userId
              and u.enabled = true and s.revokedAt is null and s.expiresAt > :now
            """)
    boolean isActive(@Param("sessionId") UUID sessionId, @Param("userId") UUID userId,
                     @Param("now") Instant now);

    @Modifying(flushAutomatically = true, clearAutomatically = true)
    @Query("update AuthSession s set s.revokedAt = :now where s.userId = :userId and s.revokedAt is null")
    int revokeAllByUser(@Param("userId") UUID userId, @Param("now") Instant now);

    @Modifying
    @Query("delete from AuthSession s where s.expiresAt < :limit")
    int deleteExpired(@Param("limit") Instant limit);
}
```

**Arquivo:** `src/main/java/com/diego/authapi/auth/RefreshTokenRepository.java`

```java
package com.diego.authapi.auth;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, UUID> {

    Optional<RefreshToken> findByTokenHash(String tokenHash);

    /** Devolve só o id, sem carregar a entidade antes de travar a sessão. */
    @Query("select t.sessionId from RefreshToken t where t.tokenHash = :hash")
    Optional<UUID> findSessionIdByTokenHash(@Param("hash") String hash);
}
```

## Erros

Uma API segura responde erros previsíveis, sem stack trace, SQL ou nomes de classes. Usamos o
formato *Problem Details* (RFC 9457).

**Arquivo:** `src/main/java/com/diego/authapi/error/ApiException.java`

```java
package com.diego.authapi.error;

import org.springframework.http.HttpStatus;

/** Erro de negócio cuja mensagem pode ser mostrada ao cliente. */
public class ApiException extends RuntimeException {

    private final HttpStatus status;

    public ApiException(HttpStatus status, String message) {
        super(message);
        this.status = status;
    }

    public HttpStatus status() {
        return status;
    }
}
```

**Arquivo:** `src/main/java/com/diego/authapi/error/GlobalExceptionHandler.java`

```java
package com.diego.authapi.error;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

import java.util.LinkedHashMap;

/** Respostas de erro no padrão RFC 9457 (Problem Details), sem stack trace. */
@RestControllerAdvice
public class GlobalExceptionHandler extends ResponseEntityExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(ApiException.class)
    ProblemDetail handleApi(ApiException ex) {
        return ProblemDetail.forStatusAndDetail(ex.status(), ex.getMessage());
    }

    // Rede de proteção: o detalhe vai para o log, nunca para o cliente.
    @ExceptionHandler(Exception.class)
    ProblemDetail handleUnexpected(Exception ex) {
        log.error("Erro não tratado", ex);
        return ProblemDetail.forStatusAndDetail(HttpStatus.INTERNAL_SERVER_ERROR, "Erro interno");
    }

    @Override
    protected ResponseEntity<Object> handleMethodArgumentNotValid(
            MethodArgumentNotValidException ex, HttpHeaders headers,
            HttpStatusCode status, WebRequest request) {
        var fields = new LinkedHashMap<String, String>();
        ex.getBindingResult().getFieldErrors()
                .forEach(e -> fields.putIfAbsent(e.getField(), e.getDefaultMessage()));
        // Devolve só o nome do campo e a mensagem, nunca o valor recebido.
        var problem = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, "Dados inválidos");
        problem.setProperty("errors", fields);
        return ResponseEntity.badRequest().body(problem);
    }
}
```

## Ponto de verificação

```bash
mvn -q compile
```

Próximo: [04. Cadastro e senha](04_cadastro_e_senha.md)
