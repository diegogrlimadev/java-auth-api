# 04. Cadastro de usuário e senha

## Hash não é criptografia

| Técnica | Volta atrás? | Serve para senha? |
|---|---|---|
| Base64 | sim, sem chave | não |
| Criptografia (AES) | sim, com a chave | não: quem pegar a chave lê todas |
| Hash rápido (MD5, SHA-256) | não | não: placas de vídeo testam bilhões por segundo |
| **Hash lento de senha (Argon2id)** | não | **sim** |

- **Salt**: valor aleatório diferente por usuário. Senhas iguais geram hashes diferentes, e
  tabelas pré-calculadas deixam de funcionar. O Spring gera e guarda o salt dentro do hash.
- **Custo**: o Argon2id gasta memória e tempo de propósito. Usamos 19 MiB, 2 iterações e
  paralelismo 1, o mínimo do
  [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
  (confira a página, os valores são revisados com o tempo). Meça no seu servidor e aumente
  enquanto o login continuar aceitável.
- **Pepper** (opcional): um segredo extra, fora do banco. Acrescenta proteção e também o
  trabalho de gerenciá-lo; não usamos aqui.

O valor gravado fica assim:

```
{argon2id}$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
```

O prefixo `{argon2id}` permite adotar outro algoritmo no futuro sem perder as senhas antigas.
Para verificar, `matches()` recalcula o hash com o mesmo salt e compara. Ninguém "descriptografa".

## Regras de senha

Seguimos a linha do NIST SP 800-63B-4: **mínimo de 15 caracteres** quando a senha é o único
fator, sem exigir "uma maiúscula e um símbolo", sem troca periódica obrigatória e recusando
senhas já vazadas. O máximo de 128 evita que alguém envie megabytes para gastar CPU.

Dois detalhes que costumam passar despercebidos:

- **Contar caracteres, não `char`**: em Java um emoji ocupa duas posições, e `@Size` aceitaria 8
  emojis como se fossem 16 caracteres. A anotação `@NewPassword` conta *code points*.
- **Normalizar (NFC)**: "é" pode chegar como um caractere ou como "e" + acento. Sem normalizar, a
  mesma senha digitada em outro aparelho falharia.

A consulta ao *Have I Been Pwned* envia apenas os 5 primeiros caracteres do SHA-1 da senha
(k-anonimato); a senha não sai do servidor. Se o serviço estiver fora do ar, o verificador do
Spring deixa o cadastro passar. Se a sua política exigir o contrário, implemente o seu.
Há um tempo limite de poucos segundos, para um serviço lento não prender as requisições.

## Código

**Arquivo:** `src/main/java/com/diego/authapi/user/Passwords.java`

```java
package com.diego.authapi.user;

import java.text.Normalizer;

public final class Passwords {

    private Passwords() {
    }

    /**
     * "é" pode chegar como um caractere ou como "e" + acento, conforme o teclado.
     * A normalização NFC faz as duas formas gerarem o mesmo hash.
     */
    public static String normalize(String password) {
        return password == null ? null : Normalizer.normalize(password, Normalizer.Form.NFC);
    }
}
```

**Arquivo:** `src/main/java/com/diego/authapi/user/NewPassword.java`

```java
package com.diego.authapi.user;

import jakarta.validation.Constraint;
import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;
import jakarta.validation.Payload;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/** Tamanho contado em code points: @Size contaria um emoji como 2 caracteres. */
@Target({ElementType.FIELD, ElementType.PARAMETER, ElementType.RECORD_COMPONENT})
@Retention(RetentionPolicy.RUNTIME)
@Constraint(validatedBy = NewPassword.Validator.class)
public @interface NewPassword {

    String message() default "deve ter entre 15 e 128 caracteres";

    Class<?>[] groups() default {};

    Class<? extends Payload>[] payload() default {};

    class Validator implements ConstraintValidator<NewPassword, String> {
        @Override
        public boolean isValid(String value, ConstraintValidatorContext context) {
            if (value == null) {
                return true; // quem cuida disso é o @NotBlank
            }
            int length = value.codePointCount(0, value.length());
            return length >= 15 && length <= 128;
        }
    }
}
```

Os DTOs controlam o que entra e o que sai. Sem eles, um cliente poderia enviar `"enabled": true`
ou receber o `passwordHash` de volta. O `toString` sobrescrito evita senha em log. O bloco `public Record { ... }` limpa os valores
**antes** da validação, e caracteres de controle são recusados com 400.

**Arquivo:** `src/main/java/com/diego/authapi/user/UserDtos.java`

```java
package com.diego.authapi.user;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.UUID;

/** DTOs: a entidade JPA nunca entra nem sai pela API. */
public final class UserDtos {

    /** Recusa caracteres de controle (o PostgreSQL nem aceita o byte nulo). */
    public static final String NO_CONTROL_CHARS = "\\P{Cc}*";

    private UserDtos() {
    }

    public record CreateUserRequest(
            @NotBlank @Size(max = 100)
            @Pattern(regexp = NO_CONTROL_CHARS, message = "contém caracteres inválidos")
            String name,
            @NotBlank @Email @Size(max = 254)
            @Pattern(regexp = NO_CONTROL_CHARS, message = "contém caracteres inválidos")
            String email,
            @NotBlank @NewPassword
            String password) {

        // Roda antes da validação.
        public CreateUserRequest {
            name = name == null ? null : name.strip();
            email = email == null ? null : email.strip();
            password = Passwords.normalize(password);
        }

        @Override
        public String toString() {
            return "CreateUserRequest[***]";
        }
    }

    public record ChangePasswordRequest(
            @NotBlank @Size(max = 256) String currentPassword,
            @NotBlank @NewPassword String newPassword) {

        public ChangePasswordRequest {
            currentPassword = Passwords.normalize(currentPassword);
            newPassword = Passwords.normalize(newPassword);
        }

        @Override
        public String toString() {
            return "ChangePasswordRequest[***]";
        }
    }

    public record UserResponse(UUID id, String name, String email, Instant createdAt) {
        static UserResponse from(User user) {
            return new UserResponse(user.getId(), user.getName(), user.getEmail(), user.getCreatedAt());
        }
    }
}
```

## Conferir a senha, com limites

Login e troca de senha conferem a senha pelo mesmo componente, com duas barreiras:

| Barreira | Chave | Freia |
|---|---|---|
| 5 falhas a cada 15 minutos | IP + e-mail | a adivinhação rápida a partir de um endereço |
| 100 falhas consecutivas | conta | o ataque distribuído por muitos IPs (o NIST exige um teto por conta) |

Em ambas a tentativa é **contada antes** de calcular o hash. Se o código primeiro consultasse o
contador e só depois somasse, dezenas de requisições paralelas passariam durante o cálculo.

O teto por conta tem um custo, e ele é real: o contador **não diminui com o tempo**, só zera quando
a senha certa é usada. Um único IP, a 5 tentativas a cada 15 minutos, bloqueia a conta de outra
pessoa em cerca de 5 horas, se ela não fizer login nesse período. Quem já está logado continua
logado, mas não consegue trocar a senha. Monitore o aviso "Senha bloqueada" no log e, antes de
abrir o sistema ao público, implemente a recuperação de senha, que deve zerar o contador. Até lá,
o desbloqueio é manual:

```sql
UPDATE users SET failed_login_count = 0 WHERE email = 'pessoa@exemplo.com';
```

**Arquivo:** `src/main/java/com/diego/authapi/security/LoginAttemptLimiter.java`

```java
package com.diego.authapi.security;

import com.diego.authapi.config.AppProperties;
import com.diego.authapi.error.ApiException;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

/** Freia a adivinhação de senha. A chave é IP + e-mail, para que poucas tentativas de um estranho não travem o seu login. */
@Component
public class LoginAttemptLimiter {

    private final int maxFailures;
    private final Cache<String, AtomicInteger> failures = Caffeine.newBuilder()
            .expireAfterWrite(Duration.ofMinutes(15))
            .maximumSize(100_000)
            .build();

    public LoginAttemptLimiter(AppProperties properties) {
        this.maxFailures = properties.rateLimit().loginFailures();
    }

    /** Conta a tentativa antes de conferir a senha, em uma operação atômica. */
    public void acquire(String key) {
        if (failures.get(key, k -> new AtomicInteger()).incrementAndGet() > maxFailures) {
            throw new ApiException(HttpStatus.TOO_MANY_REQUESTS,
                    "Muitas tentativas. Aguarde alguns minutos.");
        }
    }

    public void succeeded(String key) {
        failures.invalidate(key);
    }
}
```

**Arquivo:** `src/main/java/com/diego/authapi/auth/PasswordVerifier.java`

```java
package com.diego.authapi.auth;

import com.diego.authapi.config.AppProperties;
import com.diego.authapi.security.LoginAttemptLimiter;
import com.diego.authapi.user.User;
import com.diego.authapi.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.util.UUID;

/** Único lugar que confere senha: login e troca de senha têm os mesmos limites. */
@Component
public class PasswordVerifier {

    private static final Logger log = LoggerFactory.getLogger(PasswordVerifier.class);

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final LoginAttemptLimiter limiter;
    private final int accountFailures;
    private final String dummyHash;

    public PasswordVerifier(UserRepository users, PasswordEncoder passwordEncoder,
                            LoginAttemptLimiter limiter, AppProperties properties) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.limiter = limiter;
        this.accountFailures = properties.rateLimit().accountFailures();
        this.dummyHash = passwordEncoder.encode(UUID.randomUUID().toString());
    }

    /**
     * @param user  null se o e-mail não existe
     * @param email já normalizado
     */
    public boolean verify(User user, String email, String rawPassword, String clientIp) {
        String key = clientIp + "|" + email;
        limiter.acquire(key);
        boolean allowed = user != null
                && users.reserveLoginAttempt(user.getId(), accountFailures) == 1;

        // Sempre calcula um hash, exista o usuário ou não, para que o tempo de
        // resposta não revele quais e-mails estão cadastrados.
        boolean matches = passwordEncoder.matches(rawPassword,
                user != null ? user.getPasswordHash() : dummyHash);

        if (user != null && !allowed) {
            log.warn("Senha bloqueada por excesso de falhas: usuário {}", user.getId());
        }
        if (!allowed || !matches) {
            return false;
        }
        users.resetLoginAttempts(user.getId());
        limiter.succeeded(key);
        return true;
    }
}
```

## Cadastro e troca de senha

O hash e a consulta externa são lentos, então ficam fora de transação. Na troca de senha, a parte
final trava o usuário (`SELECT ... FOR UPDATE`), confere se o hash não mudou, grava o novo e revoga
as sessões, tudo junto.

**Arquivo:** `src/main/java/com/diego/authapi/user/UserService.java`

```java
package com.diego.authapi.user;

import com.diego.authapi.auth.PasswordVerifier;
import com.diego.authapi.auth.SessionRepository;
import com.diego.authapi.error.ApiException;
import com.diego.authapi.user.UserDtos.ChangePasswordRequest;
import com.diego.authapi.user.UserDtos.CreateUserRequest;
import com.diego.authapi.user.UserDtos.UserResponse;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.password.CompromisedPasswordChecker;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.util.UUID;

/**
 * Hash e consulta externa são lentos. Por isso ficam fora de transação, para não
 * segurar uma conexão do banco.
 */
@Service
public class UserService {

    private final UserRepository users;
    private final SessionRepository sessions;
    private final PasswordEncoder passwordEncoder;
    private final PasswordVerifier passwordVerifier;
    private final CompromisedPasswordChecker compromisedPasswords;
    private final TransactionTemplate transaction;
    private final Clock clock;

    public UserService(UserRepository users, SessionRepository sessions,
                       PasswordEncoder passwordEncoder, PasswordVerifier passwordVerifier,
                       CompromisedPasswordChecker compromisedPasswords,
                       TransactionTemplate transaction, Clock clock) {
        this.users = users;
        this.sessions = sessions;
        this.passwordEncoder = passwordEncoder;
        this.passwordVerifier = passwordVerifier;
        this.compromisedPasswords = compromisedPasswords;
        this.transaction = transaction;
        this.clock = clock;
    }

    public UserResponse register(CreateUserRequest request) {
        String email = Emails.normalize(request.email());
        rejectCompromised(request.password());
        if (users.existsByEmail(email)) {
            throw emailAlreadyUsed();
        }
        var user = new User(request.name(), email,
                passwordEncoder.encode(request.password()), clock.instant());
        try {
            return UserResponse.from(users.saveAndFlush(user));
        } catch (DataIntegrityViolationException e) {
            // Dois cadastros simultâneos: a constraint UNIQUE decide.
            // Qualquer outra violação é um erro de verdade e não pode virar 409.
            if (e.getCause() instanceof ConstraintViolationException violation
                    && "uk_users_email".equalsIgnoreCase(violation.getConstraintName())) {
                throw emailAlreadyUsed();
            }
            throw e;
        }
    }

    public UserResponse findById(UUID id) {
        return users.findById(id).map(UserResponse::from).orElseThrow(UserService::notFound);
    }

    /** Trocar a senha derruba todas as sessões, inclusive a atual. */
    public void changePassword(UUID userId, ChangePasswordRequest request, String clientIp) {
        var user = users.findById(userId).orElseThrow(UserService::notFound);
        String oldHash = user.getPasswordHash();
        if (!passwordVerifier.verify(user, user.getEmail(), request.currentPassword(), clientIp)) {
            throw wrongPassword();
        }
        rejectCompromised(request.newPassword());
        String newHash = passwordEncoder.encode(request.newPassword());

        transaction.executeWithoutResult(status -> {
            var locked = users.findByIdForUpdate(userId).orElseThrow(UserService::notFound);
            if (!locked.getPasswordHash().equals(oldHash)) {
                throw wrongPassword(); // outra troca terminou primeiro
            }
            var now = clock.instant();
            locked.changePassword(newHash, now);
            users.flush();
            sessions.revokeAllByUser(userId, now);
        });
    }

    private void rejectCompromised(String password) {
        if (compromisedPasswords.check(password).isCompromised()) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Essa senha apareceu em vazamentos de dados. Escolha outra.");
        }
    }

    private static ApiException emailAlreadyUsed() {
        return new ApiException(HttpStatus.CONFLICT, "E-mail já cadastrado");
    }

    private static ApiException notFound() {
        return new ApiException(HttpStatus.NOT_FOUND, "Usuário não encontrado");
    }

    private static ApiException wrongPassword() {
        return new ApiException(HttpStatus.BAD_REQUEST,
                "Senha atual incorreta ou bloqueada por excesso de tentativas");
    }
}
```

O usuário autenticado é representado por este registro, preenchido no capítulo 07:

**Arquivo:** `src/main/java/com/diego/authapi/security/AuthenticatedUser.java`

```java
package com.diego.authapi.security;

import java.util.UUID;

/** Quem está fazendo a requisição, extraído de um token já validado. */
public record AuthenticatedUser(UUID userId, UUID sessionId) {}
```

**Arquivo:** `src/main/java/com/diego/authapi/user/UserController.java`

```java
package com.diego.authapi.user;

import com.diego.authapi.security.AuthenticatedUser;
import com.diego.authapi.user.UserDtos.ChangePasswordRequest;
import com.diego.authapi.user.UserDtos.CreateUserRequest;
import com.diego.authapi.user.UserDtos.UserResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.net.URI;

@RestController
@RequestMapping("/api/users")
public class UserController {

    private final UserService service;

    public UserController(UserService service) {
        this.service = service;
    }

    @PostMapping
    ResponseEntity<UserResponse> register(@Valid @RequestBody CreateUserRequest request) {
        var created = service.register(request);
        return ResponseEntity.created(URI.create("/api/users/me")).body(created);
    }

    // O id vem do token validado, nunca de um parâmetro: evita IDOR.
    @GetMapping("/me")
    UserResponse me(@AuthenticationPrincipal AuthenticatedUser principal) {
        return service.findById(principal.userId());
    }

    @PutMapping("/me/password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    void changePassword(@AuthenticationPrincipal AuthenticatedUser principal,
                        @Valid @RequestBody ChangePasswordRequest request,
                        HttpServletRequest http) {
        service.changePassword(principal.userId(), request, http.getRemoteAddr());
    }
}
```

## Sobre revelar e-mails cadastrados

Responder `409 E-mail já cadastrado` é amigável, mas permite descobrir quem tem conta. A solução
completa é responder sempre a mesma coisa e mandar a diferença por e-mail, o que depende da
verificação de e-mail. Aqui o risco fica reduzido (limite por IP), não eliminado.

## Ponto de verificação

```bash
mvn -q compile
```

O endpoint ainda não pode ser chamado: até o capítulo 07, o Spring Security bloqueia tudo.

Próximo: [05. JWT](05_jwt.md)
