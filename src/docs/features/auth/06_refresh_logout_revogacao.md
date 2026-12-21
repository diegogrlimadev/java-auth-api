# 06. Login, refresh token, logout e revogação

## Por que dois tokens

Um JWT assinado vale até expirar, onde quer que esteja. Se durar 30 dias, um roubo dura 30 dias.
Se durar 10 minutos, o usuário teria que digitar a senha o tempo todo. A saída é combinar um
access token curto com um refresh token longo, **controlado pelo servidor**.

O refresh token não precisa carregar dados, então não é um JWT: são 256 bits aleatórios. No
banco fica só o SHA-256 dele. Aqui um hash rápido basta, porque não há como adivinhar um valor
aleatório desse tamanho (senhas são o oposto).

**Arquivo:** `src/main/java/com/diego/authapi/auth/RefreshTokenCodec.java`

```java
package com.diego.authapi.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;

/** Refresh token opaco: 256 bits aleatórios, sem nenhuma informação dentro. */
final class RefreshTokenCodec {

    private static final SecureRandom RANDOM = new SecureRandom();

    private RefreshTokenCodec() {
    }

    static String generate() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    // SHA-256 basta aqui (diferente de senha): o token já é impossível de adivinhar.
    static String hash(String token) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
```

## Rotação e detecção de reuso

Cada refresh token vale **uma vez**. Ao usar o token A, o servidor devolve o B; ao usar o B,
devolve o C. Imagine que um atacante copiou o A:

1. O usuário legítimo usa A e recebe B.
2. O atacante tenta usar A, que já foi usado.
3. O servidor não sabe qual dos dois é o dono, então **revoga a sessão inteira**.
4. Os dois precisam fazer login de novo, e só o dono sabe a senha.

Se o atacante usar primeiro, o alarme dispara quando o usuário legítimo tentar o mesmo token.
É a proteção recomendada pela RFC 9700.

**Consequência para o front-end:** duas chamadas de refresh simultâneas com o mesmo token
(duas abas, por exemplo) parecem reuso e derrubam a sessão. O mesmo acontece se a resposta se
perder na rede e o cliente repetir o token antigo. É uma escolha pela segurança; o capítulo 08
mostra como o cliente evita a chamada duplicada.

## Concorrência

Sem cuidado, duas requisições poderiam ler "token ainda não usado" ao mesmo tempo e gerar dois
tokens válidos. Por isso `rotate` trava a sessão (`SELECT ... FOR UPDATE`) **antes** de ler o
token. A segunda requisição espera, lê o estado já atualizado e é tratada como reuso. O logout
usa a mesma trava, então não há corrida entre renovar e sair.

Há uma segunda corrida, entre **login e troca de senha**. Conferir a senha leva tempo; um login
com a senha antiga poderia criar a sessão logo depois de a troca revogar todas. Por isso `open`
trava o **usuário** e só cria a sessão se o hash ainda for o que foi conferido. A troca de senha
usa a mesma trava.

Outro detalhe importante: ao detectar reuso, o método revoga **e** lança uma exceção. Por padrão
a exceção desfaria a transação, junto com a revogação. O `noRollbackFor` impede isso.

**Arquivo:** `src/main/java/com/diego/authapi/auth/TokenPair.java`

```java
package com.diego.authapi.auth;

import java.time.Duration;

public record TokenPair(String accessToken, Duration accessTtl,
                        String refreshToken, Duration refreshTtl) {
    @Override
    public String toString() {
        return "TokenPair[***]";
    }
}
```

**Arquivo:** `src/main/java/com/diego/authapi/auth/SessionService.java`

```java
package com.diego.authapi.auth;

import com.diego.authapi.config.AppProperties;
import com.diego.authapi.error.ApiException;
import com.diego.authapi.security.JwtService;
import com.diego.authapi.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

@Service
public class SessionService {

    private static final Logger log = LoggerFactory.getLogger(SessionService.class);

    private final UserRepository users;
    private final SessionRepository sessions;
    private final RefreshTokenRepository refreshTokens;
    private final JwtService jwtService;
    private final AppProperties properties;
    private final Clock clock;

    public SessionService(UserRepository users, SessionRepository sessions, RefreshTokenRepository refreshTokens,
                          JwtService jwtService, AppProperties properties, Clock clock) {
        this.users = users;
        this.sessions = sessions;
        this.refreshTokens = refreshTokens;
        this.jwtService = jwtService;
        this.properties = properties;
        this.clock = clock;
    }

    /**
     * Login: abre uma sessão nova e emite o primeiro par de tokens.
     *
     * A senha foi conferida fora da transação. Aqui o usuário é travado e relido:
     * se a senha mudou nesse meio-tempo, a sessão não nasce. Sem isso, um login
     * com a senha antiga sobreviveria à troca.
     */
    @Transactional
    public TokenPair open(UUID userId, String verifiedPasswordHash) {
        var user = users.findByIdForUpdate(userId)
                .filter(u -> u.isEnabled() && u.getPasswordHash().equals(verifiedPasswordHash))
                .orElseThrow(SessionService::invalid);
        Instant now = clock.instant();
        var session = sessions.save(new AuthSession(
                user.getId(), now, now.plus(properties.session().absoluteTimeout())));
        return issue(session, now);
    }

    /**
     * Rotação: cada refresh token só vale uma vez. Se um token já usado
     * reaparecer, alguém tem uma cópia; a sessão inteira é revogada.
     *
     * noRollbackFor: a revogação precisa ser gravada mesmo respondendo 401.
     */
    @Transactional(noRollbackFor = ApiException.class)
    public TokenPair rotate(String rawToken) {
        String hash = RefreshTokenCodec.hash(rawToken);
        UUID sessionId = refreshTokens.findSessionIdByTokenHash(hash).orElseThrow(SessionService::invalid);
        // A ordem importa: primeiro trava a sessão, depois lê o estado do token.
        AuthSession session = sessions.findByIdForUpdate(sessionId).orElseThrow(SessionService::invalid);
        RefreshToken current = refreshTokens.findByTokenHash(hash).orElseThrow(SessionService::invalid);

        Instant now = clock.instant();
        if (!session.isActive(now)) {
            throw invalid();
        }
        if (current.wasUsed()) {
            session.revoke(now);
            log.warn("Reuso de refresh token: sessão {} do usuário {} revogada",
                    session.getId(), session.getUserId());
            throw invalid();
        }
        if (current.isExpired(now)) {
            throw invalid();
        }
        current.markUsed(now);
        return issue(session, now);
    }

    /** Logout deste dispositivo. Idempotente: token desconhecido não é erro. */
    @Transactional
    public void revokeByRefreshToken(String rawToken) {
        refreshTokens.findSessionIdByTokenHash(RefreshTokenCodec.hash(rawToken))
                .flatMap(sessions::findByIdForUpdate)
                .ifPresent(session -> session.revoke(clock.instant()));
    }

    /** Logout de todos os dispositivos. */
    @Transactional
    public void revokeAll(UUID userId) {
        sessions.revokeAllByUser(userId, clock.instant());
    }

    /** Sem limpeza, as tabelas crescem para sempre. */
    @Scheduled(cron = "0 0 3 * * *")
    @Transactional
    public void purgeExpired() {
        sessions.deleteExpired(clock.instant().minus(Duration.ofDays(1)));
    }

    private TokenPair issue(AuthSession session, Instant now) {
        String raw = RefreshTokenCodec.generate();
        Instant idleLimit = now.plus(properties.session().idleTimeout());
        Instant expiresAt = idleLimit.isBefore(session.getExpiresAt()) ? idleLimit : session.getExpiresAt();
        refreshTokens.save(new RefreshToken(session.getId(), RefreshTokenCodec.hash(raw), now, expiresAt));

        return new TokenPair(
                jwtService.createAccessToken(session.getUserId(), session.getId()),
                properties.jwt().accessTokenTtl(),
                raw,
                Duration.between(now, expiresAt));
    }

    private static ApiException invalid() {
        // Mensagem única: não contamos ao atacante o motivo da recusa.
        return new ApiException(HttpStatus.UNAUTHORIZED, "Sessão inválida ou expirada");
    }
}
```

## Duas expirações

- **Por inatividade** (7 dias): cada renovação ganha mais 7 dias.
- **Absoluta** (30 dias, contados do login): nada prorroga. Limita o estrago de um roubo silencioso.

## Como funciona o logout

"Apagar o token no navegador" não é logout: uma cópia continuaria funcionando. O servidor
precisa **revogar**.

| Situação | O que revogar | Onde no código |
|---|---|---|
| Sair deste dispositivo | a sessão do cookie | `revokeByRefreshToken` |
| Sair de todos | todas as sessões do usuário | `revokeAll` |
| Trocar a senha | todas as sessões | `UserService.changePassword` |
| Reuso detectado | a sessão afetada | `rotate` |
| Bloquear um usuário | `enabled = false` | consulta `isActive` |

Bloquear um usuário derruba o access token na hora e impede novos logins. A sessão dele não é
apagada: chame também `revokeAll`, senão o `/refresh` continua emitindo tokens (que a API
recusa) e a sessão volta a valer se a conta for reativada.

O `/logout` não exige access token: ele precisa funcionar justamente quando o token já expirou.

## E o access token, como se revoga?

Um JWT sozinho não pode ser revogado. Há três estratégias:

| Estratégia | Revogação | Custo |
|---|---|---|
| Só esperar expirar | até 10 min de atraso | nenhum |
| Lista negra de `jti` (ex.: Redis) | imediata | consulta a cada requisição e mais uma peça |
| **Checar a sessão do claim `sid`** (usada aqui) | imediata | uma consulta indexada por requisição |

Escolhemos a terceira porque reaproveita a tabela de sessões e cobre logout, troca de senha,
bloqueio e reuso com um único mecanismo. O preço é que a validação deixa de ser "sem estado".
Se um dia o volume tornar essa consulta um gargalo, use cache curto ou aceite a primeira opção.

## Login sem vazar informação

- Mensagem única: "E-mail ou senha inválidos".
- **Tempo** parecido: se o e-mail não existe, ainda assim calculamos um hash falso. Sobra uma
  diferença de poucos milissegundos (só contas existentes gravam o contador de falhas), que um
  atacante paciente pode medir. Como o `409` do cadastro já revela e-mails, aceitamos o risco.
- Limites de falhas do capítulo 04 (IP + e-mail e por conta). Conta bloqueada responde a mesma
  mensagem. Contra ataques grandes, some WAF, CAPTCHA ou MFA.

**Arquivo:** `src/main/java/com/diego/authapi/auth/AuthDtos.java`

```java
package com.diego.authapi.auth;

import com.diego.authapi.user.Passwords;
import com.diego.authapi.user.UserDtos;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public final class AuthDtos {

    private AuthDtos() {
    }

    public record LoginRequest(
            @NotBlank @Size(max = 254)
            @Pattern(regexp = UserDtos.NO_CONTROL_CHARS, message = "contém caracteres inválidos")
            String email,
            @NotBlank @Size(max = 256) String password) {

        public LoginRequest {
            email = email == null ? null : email.strip();
            password = Passwords.normalize(password);
        }

        @Override
        public String toString() {
            return "LoginRequest[***]";
        }
    }

    /** O refresh token NÃO aparece aqui: ele vai só no cookie HttpOnly. */
    public record TokenResponse(String accessToken, String tokenType, long expiresIn) {
        static TokenResponse from(TokenPair pair) {
            return new TokenResponse(pair.accessToken(), "Bearer", pair.accessTtl().toSeconds());
        }
    }
}
```

**Arquivo:** `src/main/java/com/diego/authapi/auth/AuthService.java`

```java
package com.diego.authapi.auth;

import com.diego.authapi.auth.AuthDtos.LoginRequest;
import com.diego.authapi.error.ApiException;
import com.diego.authapi.user.Emails;
import com.diego.authapi.user.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

@Service
public class AuthService {

    private final UserRepository users;
    private final PasswordVerifier passwordVerifier;
    private final SessionService sessionService;

    public AuthService(UserRepository users, PasswordVerifier passwordVerifier,
                       SessionService sessionService) {
        this.users = users;
        this.passwordVerifier = passwordVerifier;
        this.sessionService = sessionService;
    }

    public TokenPair login(LoginRequest request, String clientIp) {
        String email = Emails.normalize(request.email());
        var user = users.findByEmail(email).orElse(null);

        if (!passwordVerifier.verify(user, email, request.password(), clientIp) || !user.isEnabled()) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "E-mail ou senha inválidos");
        }
        return sessionService.open(user.getId(), user.getPasswordHash());
    }
}
```

## O cookie

**Arquivo:** `src/main/java/com/diego/authapi/auth/RefreshCookies.java`

```java
package com.diego.authapi.auth;

import com.diego.authapi.config.AppProperties;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import java.time.Duration;

@Component
public class RefreshCookies {

    private final AppProperties.Cookie settings;

    public RefreshCookies(AppProperties properties) {
        this.settings = properties.cookie();
    }

    public ResponseCookie create(String token, Duration maxAge) {
        return ResponseCookie.from(settings.name(), token)
                .httpOnly(true)               // JavaScript não lê
                .secure(settings.secure())    // só trafega em HTTPS
                .sameSite("Strict")           // não vai em requisições de outros sites
                .path("/api/auth")            // só vai para os endpoints de autenticação
                .maxAge(maxAge)
                .build();                     // sem Domain: vale só para este host
    }

    /** Para apagar, o navegador exige o mesmo nome e Path, com Max-Age=0. */
    public ResponseCookie clear() {
        return create("", Duration.ZERO);
    }
}
```

**Arquivo:** `src/main/java/com/diego/authapi/auth/AuthController.java`

```java
package com.diego.authapi.auth;

import com.diego.authapi.auth.AuthDtos.LoginRequest;
import com.diego.authapi.auth.AuthDtos.TokenResponse;
import com.diego.authapi.error.ApiException;
import com.diego.authapi.security.AuthenticatedUser;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.WebUtils;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    /**
     * Cabeçalho que um formulário de outro site não consegue enviar (anti-CSRF).
     * Só a presença importa; sem ele o Spring responde 400.
     */
    static final String CSRF_HEADER = "X-CSRF-Protection";

    private final AuthService authService;
    private final SessionService sessionService;
    private final RefreshCookies cookies;

    public AuthController(AuthService authService, SessionService sessionService, RefreshCookies cookies) {
        this.authService = authService;
        this.sessionService = sessionService;
        this.cookies = cookies;
    }

    @PostMapping("/login")
    ResponseEntity<TokenResponse> login(@Valid @RequestBody LoginRequest body, HttpServletRequest request) {
        return respond(authService.login(body, request.getRemoteAddr()));
    }

    @PostMapping("/refresh")
    ResponseEntity<TokenResponse> refresh(@RequestHeader(CSRF_HEADER) String csrf,
                                          HttpServletRequest request) {
        String token = readCookie(request);
        if (token == null) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Sessão inválida ou expirada");
        }
        return respond(sessionService.rotate(token));
    }

    /** Público de propósito: tem que funcionar mesmo com o access token expirado. */
    @PostMapping("/logout")
    ResponseEntity<Void> logout(@RequestHeader(CSRF_HEADER) String csrf,
                                HttpServletRequest request) {
        String token = readCookie(request);
        if (token != null) {
            sessionService.revokeByRefreshToken(token);
        }
        return cleared();
    }

    /** Exige access token válido: encerra todas as sessões do usuário. */
    @PostMapping("/logout-all")
    ResponseEntity<Void> logoutAll(@AuthenticationPrincipal AuthenticatedUser principal) {
        sessionService.revokeAll(principal.userId());
        return cleared();
    }

    private String readCookie(HttpServletRequest request) {
        var cookie = WebUtils.getCookie(request, cookies.clear().getName());
        return cookie == null || cookie.getValue().isBlank() ? null : cookie.getValue();
    }

    private ResponseEntity<TokenResponse> respond(TokenPair pair) {
        return ResponseEntity.ok()
                .header(HttpHeaders.SET_COOKIE,
                        cookies.create(pair.refreshToken(), pair.refreshTtl()).toString())
                .body(TokenResponse.from(pair));
    }

    private ResponseEntity<Void> cleared() {
        return ResponseEntity.noContent()
                .header(HttpHeaders.SET_COOKIE, cookies.clear().toString())
                .build();
    }
}
```

## Ponto de verificação

```bash
mvn -q compile
```

Próximo: [07. Spring Security](07_spring_security.md)
