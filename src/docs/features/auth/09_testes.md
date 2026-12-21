# 09. Testes

Segurança sem teste se perde na primeira refatoração. Estes testes sobem a aplicação inteira com
um PostgreSQL descartável (Testcontainers), então o **Docker precisa estar rodando**. Eles não
tocam no seu banco de desenvolvimento.

Um teste só vale se falhar quando a proteção some. Por isso cada caso de JWT usa um token correto
em tudo, menos no ponto testado, e os testes de concorrência seguram a trava no banco e verificam
que a outra operação espera. Experimente: troque `verifier.verify(token)` por `JWT.decode(token)`
e rode de novo; um teste precisa quebrar.

**Arquivo:** `src/test/java/com/diego/authapi/AuthFlowTest.java`

```java
package com.diego.authapi;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import com.diego.authapi.auth.SessionRepository;
import com.diego.authapi.auth.SessionService;
import com.diego.authapi.error.ApiException;
import com.diego.authapi.user.UserRepository;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.json.JsonMapper;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "app.jwt.secret=dGVzdGUtdGVzdGUtdGVzdGUtdGVzdGUtdGVzdGUtMTI=",
        "app.password.check-compromised=false",   // teste não depende de internet
        "app.rate-limit.requests-per-minute=1000",
        "app.rate-limit.account-failures=8"
})
@AutoConfigureMockMvc
@Testcontainers
class AuthFlowTest {

    @Container
    @ServiceConnection
    static PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17-alpine");

    private static final String PASSWORD = "uma frase-senha bem longa";
    private static final String COOKIE = "__Secure-refresh_token";

    @Autowired MockMvc mvc;
    @Autowired JsonMapper json;
    @Autowired JdbcTemplate jdbc;

    private static final String SECRET = "dGVzdGUtdGVzdGUtdGVzdGUtdGVzdGUtdGVzdGUtMTI=";

    @Autowired SessionService sessionService;
    @Autowired SessionRepository sessions;
    @Autowired UserRepository users;
    @Autowired TransactionTemplate transaction;

    private record Login(String accessToken, Cookie cookie) {}

    private String register() throws Exception {
        String email = UUID.randomUUID() + "@exemplo.com";
        mvc.perform(post("/api/users").contentType(MediaType.APPLICATION_JSON)
                        .content(body("name", "Maria", "email", email, "password", PASSWORD)))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.password").doesNotExist())
                .andExpect(jsonPath("$.passwordHash").doesNotExist());
        return email;
    }

    private String body(String... pairs) {
        var node = json.createObjectNode();
        for (int i = 0; i < pairs.length; i += 2) node.put(pairs[i], pairs[i + 1]);
        return node.toString();
    }

    private Login login(String email) throws Exception {
        return read(mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content(body("email", email, "password", PASSWORD)))
                .andExpect(status().isOk()).andReturn());
    }

    private Login read(MvcResult result) throws Exception {
        String token = json.readTree(result.getResponse().getContentAsString())
                .get("accessToken").asString();
        return new Login(token, result.getResponse().getCookie(COOKIE));
    }

    private void me(String token, int expected) throws Exception {
        mvc.perform(get("/api/users/me").header("Authorization", "Bearer " + token))
                .andExpect(status().is(expected));
    }

    private MvcResult refresh(Cookie cookie, int expected) throws Exception {
        return mvc.perform(post("/api/auth/refresh").header("X-CSRF-Protection", "1").cookie(cookie))
                .andExpect(status().is(expected)).andReturn();
    }

    @Test
    void passwordIsStoredAsArgon2Hash() throws Exception {
        String email = register();
        String hash = jdbc.queryForObject("select password_hash from users where email = ?", String.class, email);
        assertThat(hash).startsWith("{argon2id}$argon2id$").doesNotContain(PASSWORD);
    }

    @Test
    void duplicatedEmailIsRejectedIgnoringCase() throws Exception {
        String email = register();
        mvc.perform(post("/api/users").contentType(MediaType.APPLICATION_JSON)
                        .content(body("name", "Outra", "email", email.toUpperCase(), "password", PASSWORD)))
                .andExpect(status().isConflict());
    }

    @Test
    void shortPasswordIsRejected() throws Exception {
        mvc.perform(post("/api/users").contentType(MediaType.APPLICATION_JSON)
                        .content(body("name", "Ana", "email", "ana@exemplo.com", "password", "curta")))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors.password").exists());
    }

    @Test
    void loginSetsHardenedCookieAndTokenGivesAccess() throws Exception {
        String email = register();
        var result = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content(body("email", email, "password", PASSWORD)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.refreshToken").doesNotExist())
                .andReturn();
        assertThat(result.getResponse().getHeader("Set-Cookie"))
                .contains("HttpOnly", "Secure", "SameSite=Strict", "Path=/api/auth");
        me(read(result).accessToken(), 200);
    }

    @Test
    void wrongPasswordThenBlockedAfterFiveFailures() throws Exception {
        String email = register();
        for (int i = 0; i < 6; i++) {
            mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                            .content(body("email", email, "password", "senha errada qualquer")))
                    .andExpect(status().is(i < 5 ? 401 : 429));
        }
    }

    @Test
    void requestWithoutOrWithForgedTokenIsUnauthorized() throws Exception {
        mvc.perform(get("/api/users/me")).andExpect(status().isUnauthorized());
        String forged = JWT.create().withSubject(UUID.randomUUID().toString())
                .sign(Algorithm.HMAC256("outra-chave"));
        me(forged, 401);
        me(JWT.create().sign(Algorithm.none()), 401);
    }

    @Test
    void refreshRotatesAndReuseRevokesTheSession() throws Exception {
        Login first = login(register());
        Login second = read(refresh(first.cookie(), 200));
        assertThat(second.cookie().getValue()).isNotEqualTo(first.cookie().getValue());

        refresh(first.cookie(), 401);        // reuso do token antigo
        refresh(second.cookie(), 401);       // a sessão toda caiu
        me(second.accessToken(), 401);       // inclusive o access token
    }

    @Test
    void refreshWithoutCsrfHeaderIsRejected() throws Exception {
        Login login = login(register());
        mvc.perform(post("/api/auth/refresh").cookie(login.cookie()))
                .andExpect(status().isBadRequest());
        refresh(login.cookie(), 200);        // e o token continua válido
    }

    @Test
    void logoutRevokesOnlyThatDevice() throws Exception {
        String email = register();
        Login phone = login(email);
        Login laptop = login(email);

        mvc.perform(post("/api/auth/logout").header("X-CSRF-Protection", "1").cookie(phone.cookie()))
                .andExpect(status().isNoContent())
                .andExpect(cookie().maxAge(COOKIE, 0));

        me(phone.accessToken(), 401);
        refresh(phone.cookie(), 401);
        me(laptop.accessToken(), 200);
    }

    @Test
    void logoutAllRevokesEveryDevice() throws Exception {
        String email = register();
        Login phone = login(email);
        Login laptop = login(email);

        mvc.perform(post("/api/auth/logout-all").header("Authorization", "Bearer " + phone.accessToken()))
                .andExpect(status().isNoContent());

        me(phone.accessToken(), 401);
        me(laptop.accessToken(), 401);
        refresh(laptop.cookie(), 401);
    }

    @Test
    void changingPasswordRevokesSessions() throws Exception {
        Login login = login(register());
        mvc.perform(put("/api/users/me/password").header("Authorization", "Bearer " + login.accessToken())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body("currentPassword", PASSWORD, "newPassword", "outra frase-senha longa")))
                .andExpect(status().isNoContent());
        me(login.accessToken(), 401);
        refresh(login.cookie(), 401);
    }

    /** Token completo e correto em tudo, menos no que cada caso altera. */
    private String forge(String accessToken, String issuer, String audience,
                         Instant expiresAt, Algorithm algorithm) {
        var real = JWT.decode(accessToken);
        return JWT.create().withHeader(Map.of("typ", "at+jwt"))
                .withIssuer(issuer).withAudience(audience)
                .withSubject(real.getSubject())
                .withClaim("sid", real.getClaim("sid").asString())
                .withExpiresAt(expiresAt)
                .sign(algorithm);
    }

    @Test
    void eachJwtRuleIsEnforced() throws Exception {
        String token = login(register()).accessToken();
        var key = Algorithm.HMAC256(Base64.getDecoder().decode(SECRET));
        var later = Instant.now().plusSeconds(300);
        String iss = "java-auth-api";
        String aud = "java-auth-api-clients";

        me(forge(token, iss, aud, later, key), 200);   // controle: o molde é válido
        me(forge(token, iss, aud, later, Algorithm.HMAC256("outra-chave")), 401);
        me(forge(token, "outro-emissor", aud, later, key), 401);
        me(forge(token, iss, "outro-publico", later, key), 401);
        me(forge(token, iss, aud, Instant.now().minusSeconds(60), key), 401);
    }

    @Test
    void parallelRefreshAllowsOnlyOne() throws Exception {
        String email = register();
        for (int round = 0; round < 5; round++) {
            Cookie cookie = login(email).cookie();
            var statuses = inParallel(8, i -> mvc.perform(post("/api/auth/refresh")
                            .header("X-CSRF-Protection", "1").cookie(cookie))
                    .andReturn().getResponse().getStatus());
            assertThat(statuses).containsOnlyOnce(200).containsOnly(200, 401);
        }
    }

    @Test
    void parallelGuessesCannotExceedTheLimit() throws Exception {
        String email = register();
        var statuses = inParallel(20, i -> tryLogin(email, "senha errada qualquer", "10.0.0.1"));
        assertThat(statuses).filteredOn(s -> s == 401).hasSize(5);
        assertThat(statuses).filteredOn(s -> s == 429).hasSize(15);
    }

    @Test
    void accountIsBlockedAfterTooManyFailuresFromManyAddresses() throws Exception {
        String email = register();
        for (int i = 0; i < 8; i++) {
            assertThat(tryLogin(email, "senha errada qualquer", "10.1.0." + i)).isEqualTo(401);
        }
        // Mesmo a senha certa, de um endereço novo, passa a ser recusada.
        assertThat(tryLogin(email, PASSWORD, "10.1.0.99")).isEqualTo(401);
    }

    /** O login conferiu a senha, mas a troca termina antes de a sessão nascer. */
    @Test
    void sessionIsNotOpenedIfPasswordChangesDuringLogin() throws Exception {
        var user = users.findByEmail(register()).orElseThrow();
        var executor = Executors.newSingleThreadExecutor();
        try {
            var pending = transaction.execute(status -> {
                var locked = users.findByIdForUpdate(user.getId()).orElseThrow();
                var future = executor.submit(() -> sessionService.open(user.getId(), user.getPasswordHash()));
                assertStillWaiting(future);          // o login espera a trava
                locked.changePassword("{argon2id}outro-hash", Instant.now());
                return future;
            });
            assertThatThrownBy(() -> pending.get(5, TimeUnit.SECONDS))
                    .hasCauseInstanceOf(ApiException.class);
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void refreshWaitsForALogoutInProgress() throws Exception {
        Login login = login(register());
        var sessionId = UUID.fromString(JWT.decode(login.accessToken()).getClaim("sid").asString());
        var executor = Executors.newSingleThreadExecutor();
        try {
            var pending = transaction.execute(status -> {
                var session = sessions.findByIdForUpdate(sessionId).orElseThrow();
                var future = executor.submit(() -> sessionService.rotate(login.cookie().getValue()));
                assertStillWaiting(future);
                session.revoke(Instant.now());
                return future;
            });
            assertThatThrownBy(() -> pending.get(5, TimeUnit.SECONDS))
                    .hasCauseInstanceOf(ApiException.class);
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void expiredSessionStopsWorking() throws Exception {
        Login login = login(register());
        jdbc.update("update auth_sessions set expires_at = now() - interval '1 minute' where id = ?::uuid",
                JWT.decode(login.accessToken()).getClaim("sid").asString());
        me(login.accessToken(), 401);
        refresh(login.cookie(), 401);
    }

    @Test
    void controlCharactersAreRejectedAsInvalidInput() throws Exception {
        mvc.perform(post("/api/users").contentType(MediaType.APPLICATION_JSON)
                        .content(body("name", "a\u0000b", "email", "nulo@exemplo.com", "password", PASSWORD)))
                .andExpect(status().isBadRequest());
        assertThat(tryLogin("a\u0000@b.com", PASSWORD, "10.2.0.1")).isEqualTo(400);
    }

    @Test
    void emailSpacesAreTrimmedAndPasswordIsNormalized() throws Exception {
        String email = UUID.randomUUID() + "@exemplo.com";
        String composed = "caf\u00e9 com leite bem quente";     // é em um caractere
        String decomposed = "cafe\u0301 com leite bem quente";  // e + acento
        mvc.perform(post("/api/users").contentType(MediaType.APPLICATION_JSON)
                        .content(body("name", "Ana", "email", "  " + email + " ", "password", composed)))
                .andExpect(status().isCreated());
        assertThat(tryLogin(email, decomposed, "10.3.0.1")).isEqualTo(200);
    }

    @Test
    void passwordLengthCountsCharactersNotUtf16Units() throws Exception {
        mvc.perform(post("/api/users").contentType(MediaType.APPLICATION_JSON)
                        .content(body("name", "Ana", "email", "emoji@exemplo.com",
                                "password", "\uD83D\uDD11".repeat(8))))
                .andExpect(status().isBadRequest());
    }

    private int tryLogin(String email, String password, String ip) throws Exception {
        return mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content(body("email", email, "password", password))
                        .with(request -> { request.setRemoteAddr(ip); return request; }))
                .andReturn().getResponse().getStatus();
    }

    private interface Call {
        int run(int index) throws Exception;
    }

    private static List<Integer> inParallel(int times, Call call) throws Exception {
        try (var executor = Executors.newFixedThreadPool(times)) {
            var start = new CountDownLatch(1);
            var futures = IntStream.range(0, times)
                    .mapToObj(i -> executor.submit(() -> { start.await(); return call.run(i); }))
                    .toList();
            start.countDown();
            var results = new ArrayList<Integer>();
            for (var future : futures) results.add(future.get(30, TimeUnit.SECONDS));
            return results;
        }
    }

    private static void assertStillWaiting(Future<?> future) {
        assertThatThrownBy(() -> future.get(700, TimeUnit.MILLISECONDS))
                .isInstanceOf(TimeoutException.class);
    }
}
```

**Arquivo:** `src/test/java/com/diego/authapi/RateLimitFilterTest.java`

```java
package com.diego.authapi;

import com.diego.authapi.security.RateLimitFilter;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

class RateLimitFilterTest {

    private final RateLimitFilter filter = new RateLimitFilter(2);

    private int status(String path) throws Exception {
        var request = new MockHttpServletRequest("POST", path);
        var response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());
        return response.getStatus();
    }

    @Test
    void limitsCredentialRoutesButNeverLogout() throws Exception {
        assertThat(status("/api/auth/login")).isEqualTo(200);
        assertThat(status("/api/auth/refresh")).isEqualTo(200);
        assertThat(status("/api/auth/login")).isEqualTo(429);
        assertThat(status("/api/users")).isEqualTo(429);
        assertThat(status("/api/auth/logout")).isEqualTo(200);
        assertThat(status("/api/auth/logout-all")).isEqualTo(200);
    }
}
```

## Ponto de verificação

```bash
mvn test
```

Esperado: `Tests run: 22, Failures: 0, Errors: 0, Skipped: 0` e `BUILD SUCCESS`.

Há avisos normais no log, como os de reuso de refresh token e de conta bloqueada, que os testes provocam de propósito.

Próximo: [10. Produção](10_producao.md)
