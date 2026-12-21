# 07. Spring Security: juntando tudo

Uma requisição atravessa uma fila de filtros antes de chegar ao controller:

```
limite por IP → filtro JWT → autorização → controller
```

- **Autenticação**: quem é você? (filtro JWT)
- **Autorização**: você pode? (regras das rotas)
- **401**: não sei quem você é. **403**: sei, mas não pode.

## Filtro JWT

Valida o token e a sessão, e coloca o usuário no contexto da requisição.

**Arquivo:** `src/main/java/com/diego/authapi/security/JwtAuthenticationFilter.java`

```java
package com.diego.authapi.security;

import com.diego.authapi.auth.SessionRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Clock;
import java.util.List;

/**
 * Sem @Component: quem instancia é o SecurityConfig. Como bean, o Spring Boot
 * o registraria uma segunda vez, fora da cadeia de segurança.
 */
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final SessionRepository sessions;
    private final Clock clock;

    public JwtAuthenticationFilter(JwtService jwtService, SessionRepository sessions, Clock clock) {
        this.jwtService = jwtService;
        this.sessions = sessions;
        this.clock = clock;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (header != null && header.startsWith("Bearer ")) {
            jwtService.verify(header.substring(7))
                    // Assinatura válida não basta: a sessão pode ter sido revogada.
                    .filter(user -> sessions.isActive(user.sessionId(), user.userId(), clock.instant()))
                    .ifPresent(user -> {
                        var context = SecurityContextHolder.createEmptyContext();
                        context.setAuthentication(
                                UsernamePasswordAuthenticationToken.authenticated(user, null, List.of()));
                        SecurityContextHolder.setContext(context);
                    });
        }
        // Sem autenticação, segue adiante; a autorização decide se responde 401.
        chain.doFilter(request, response);
    }
}
```

## Limite de requisições

Argon2 gasta memória e CPU: sem limite, o próprio login vira alvo de negação de serviço.

O `/logout` fica **fora** do limite: se ele respondesse 429, a sessão continuaria viva.

**Arquivo:** `src/main/java/com/diego/authapi/security/RateLimitFilter.java`

```java
package com.diego.authapi.security;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpMethod;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Limite por IP nas rotas que recebem credenciais. O contador vive na memória DESTA instância:
 * com várias instâncias, use o gateway/proxy ou um contador compartilhado.
 */
public class RateLimitFilter extends OncePerRequestFilter {

    // O logout fica de fora: bloqueá-lo deixaria a sessão viva.
    // O matcher compara o caminho já decodificado. Comparar getRequestURI() na mão
    // deixaria "/api/%61uth/login" escapar do limite.
    private static final RequestMatcher LIMITED = limited();

    private final int limit;
    private final Cache<String, AtomicInteger> counters = Caffeine.newBuilder()
            .expireAfterWrite(Duration.ofMinutes(1))
            .maximumSize(100_000)
            .build();

    public RateLimitFilter(int limit) {
        this.limit = limit;
    }

    private static RequestMatcher limited() {
        var path = PathPatternRequestMatcher.withDefaults();
        return new OrRequestMatcher(
                path.matcher(HttpMethod.POST, "/api/auth/login"),
                path.matcher(HttpMethod.POST, "/api/auth/refresh"),
                path.matcher(HttpMethod.POST, "/api/users"),
                path.matcher(HttpMethod.PUT, "/api/users/me/password"));
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !LIMITED.matches(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {
        int count = counters.get(request.getRemoteAddr(), ip -> new AtomicInteger()).incrementAndGet();
        if (count > limit) {
            response.setHeader("Retry-After", "60");
            Problems.write(response, 429, "Muitas requisições. Tente novamente em instantes.");
            return;
        }
        chain.doFilter(request, response);
    }
}
```

**Arquivo:** `src/main/java/com/diego/authapi/security/Problems.java`

```java
package com.diego.authapi.security;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;

import java.io.IOException;

/** Erros gerados em filtros não passam pelo @RestControllerAdvice. */
final class Problems {

    private Problems() {
    }

    // "detail" é sempre um texto fixo do código, nunca entrada do usuário.
    static void write(HttpServletResponse response, int status, String detail) throws IOException {
        response.setStatus(status);
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write("{\"status\":%d,\"detail\":\"%s\"}".formatted(status, detail));
    }
}
```

## Configuração

A regra mais importante é `anyRequest().authenticated()`: uma rota nova nasce **fechada**.
O Spring Security também adiciona sozinho cabeçalhos como `X-Content-Type-Options`,
`Cache-Control: no-store` e, em HTTPS, `Strict-Transport-Security`.

| Trecho | O que faz |
|---|---|
| `csrf(disable)` | a proteção de CSRF é feita de outra forma (capítulo 08) |
| `cors(...)` | quais origens do navegador podem chamar a API |
| `formLogin`, `httpBasic`, `logout` desligados | não há tela de login nem sessão do servlet |
| `STATELESS` | o Spring não cria `JSESSIONID` |
| `permitAll()` | as únicas rotas públicas |
| `authenticationEntryPoint` | resposta 401 |
| `addFilterBefore` | define a ordem: limite, depois JWT |

No CORS: `setAllowedOrigins` é a lista exata de sites; `setAllowedHeaders` libera os cabeçalhos que o
front envia; `setAllowCredentials(true)` permite o cookie; `setMaxAge` guarda o *preflight* (a
requisição `OPTIONS` que o navegador faz antes) por uma hora.

**Arquivo:** `src/main/java/com/diego/authapi/security/SecurityConfig.java`

```java
package com.diego.authapi.security;

import com.diego.authapi.auth.SessionRepository;
import com.diego.authapi.config.AppProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.time.Clock;
import java.util.List;

@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, JwtService jwtService,
                                    SessionRepository sessions, Clock clock,
                                    AppProperties properties) throws Exception {
        var jwtFilter = new JwtAuthenticationFilter(jwtService, sessions, clock);
        var rateLimit = new RateLimitFilter(properties.rateLimit().requestsPerMinute());

        return http
                // O CSRF padrão é desligado porque a API se autentica pelo cabeçalho
                // Authorization. As rotas que usam cookie têm SameSite=Strict e
                // exigem o cabeçalho X-CSRF-Protection.
                .csrf(AbstractHttpConfigurer::disable)
                .cors(cors -> cors.configurationSource(corsSource(properties)))
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(HttpMethod.POST, "/api/users", "/api/auth/login",
                                "/api/auth/refresh", "/api/auth/logout").permitAll()
                        .requestMatchers("/actuator/health/**", "/error").permitAll()
                        .anyRequest().authenticated())   // o padrão é negar
                .exceptionHandling(e -> e
                        .authenticationEntryPoint((request, response, ex) -> {
                            response.setHeader("WWW-Authenticate", "Bearer");
                            Problems.write(response, 401, "Autenticação necessária");
                        })
                        .accessDeniedHandler((request, response, ex) ->
                                Problems.write(response, 403, "Acesso negado")))
                .addFilterBefore(jwtFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterBefore(rateLimit, JwtAuthenticationFilter.class)
                .build();
    }

    private CorsConfigurationSource corsSource(AppProperties properties) {
        var config = new CorsConfiguration();
        config.setAllowedOrigins(properties.cors().allowedOrigins()); // nunca "*"
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE"));
        config.setAllowedHeaders(List.of("Authorization", "Content-Type", "X-CSRF-Protection"));
        config.setAllowCredentials(true); // permite o cookie entre origens do mesmo site
        config.setMaxAge(3600L);
        var source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        return source;
    }
}
```

## Ponto de verificação: o fluxo inteiro

```bash
docker compose up -d
```

```bash
mvn spring-boot:run
```

Em outro terminal, na mesma pasta:

```bash
curl -i http://localhost:8080/api/users -H 'Content-Type: application/json' -d '{"name":"Maria","email":"maria@exemplo.com","password":"uma frase-senha bem longa 93 xq"}'
```

Esperado: `201`. Agora o login. `-c jar` guarda o cookie no arquivo `jar`:

```bash
curl -i -c jar http://localhost:8080/api/auth/login -H 'Content-Type: application/json' -d '{"email":"maria@exemplo.com","password":"uma frase-senha bem longa 93 xq"}'
```

Esperado: `200`, um `Set-Cookie` com `HttpOnly; Secure; SameSite=Strict` e o `accessToken`.
Copie o token e use no lugar de `COLE_AQUI`:

```bash
curl -i http://localhost:8080/api/users/me -H 'Authorization: Bearer COLE_AQUI'
```

Renovar (`200` e um cookie novo):

```bash
curl -i -b jar -c jar -X POST http://localhost:8080/api/auth/refresh -H 'X-CSRF-Protection: 1'
```

Sair (`204`):

```bash
curl -i -b jar -c jar -X POST http://localhost:8080/api/auth/logout -H 'X-CSRF-Protection: 1'
```

Repita o `/users/me` com o mesmo token: agora é `401`, mesmo sem ele ter expirado.
Ao terminar, apague o arquivo com `rm jar`.

Próximo: [08. HttpOnly, XSS, CSRF e front-end](08_cookies_xss_csrf.md)
