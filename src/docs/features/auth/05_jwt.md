# 05. JWT com Auth0 java-jwt

## O que é

Um JWT são três partes em Base64URL separadas por ponto: `header.payload.assinatura`.

```json
{ "typ": "at+jwt", "alg": "HS256" }
{ "iss": "java-auth-api", "aud": "java-auth-api-clients", "sub": "<id do usuário>",
  "sid": "<id da sessão>", "jti": "<id do token>", "iat": 1797815561, "exp": 1797816161 }
```

**O payload não é secreto.** Qualquer um decodifica. A assinatura garante apenas que ninguém
alterou o conteúdo. Nunca coloque senha, documento ou outro dado sensível.

| Claim | Significado | Validamos? |
|---|---|---|
| `iss` | quem emitiu | sim |
| `aud` | para quem vale | sim |
| `sub` | o usuário | presença |
| `exp` | expiração | sim, com 5 s de folga |
| `sid` | a sessão (claim nosso) | sim, contra o banco |
| `jti`, `iat` | identificação e auditoria | não |

## Armadilhas que o código evita

- **`alg: none` e troca de algoritmo**: o verificador é construído com o algoritmo fixo.
- **Decodificar sem verificar**: `JWT.decode()` **não** confere a assinatura. Use sempre
  `verifier.verify()`.
- **Chave fraca**: com HS256, uma chave curta pode ser quebrada offline. Exigimos 32 bytes aleatórios.
- **Token sem expiração**: exigimos `exp`.
- **Confundir tipos de token**: conferimos `typ = at+jwt`.

## HS256 ou RS256?

**HS256** usa a mesma chave para assinar e validar; é simples e adequado quando só esta API
faz as duas coisas. Se **outros serviços** precisarem validar os tokens, use **RS256** ou
**ES256**: a chave privada assina aqui e os outros recebem só a pública.

## Código

**Arquivo:** `src/main/java/com/diego/authapi/security/JwtService.java`

```java
package com.diego.authapi.security;

import com.auth0.jwt.JWT;
import com.auth0.jwt.JWTVerifier;
import com.auth0.jwt.algorithms.Algorithm;
import com.auth0.jwt.exceptions.JWTVerificationException;
import com.auth0.jwt.interfaces.DecodedJWT;
import com.diego.authapi.config.AppProperties;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;

@Service
public class JwtService {

    private static final String SESSION_CLAIM = "sid";
    private static final String TOKEN_TYPE = "at+jwt"; // RFC 9068

    private final AppProperties.Jwt settings;
    private final Clock clock;
    private final Algorithm algorithm;
    private final JWTVerifier verifier;

    public JwtService(AppProperties properties, Clock clock) {
        this.settings = properties.jwt();
        this.clock = clock;

        byte[] key = Base64.getDecoder().decode(settings.secret());
        if (key.length < 32) {
            throw new IllegalStateException("JWT_SECRET precisa ter ao menos 32 bytes (openssl rand -base64 32)");
        }
        this.algorithm = Algorithm.HMAC256(key);
        // O algoritmo é fixado aqui; o "alg" escrito no token não é obedecido.
        this.verifier = JWT.require(algorithm)
                .withIssuer(settings.issuer())
                .withAudience(settings.audience())
                .withClaimPresence("sub")
                .withClaimPresence("exp")
                .withClaimPresence(SESSION_CLAIM)
                .acceptLeeway(5)
                .build();
    }

    public String createAccessToken(UUID userId, UUID sessionId) {
        Instant now = clock.instant();
        // O payload é apenas codificado em Base64: nada sensível aqui.
        return JWT.create()
                .withHeader(java.util.Map.of("typ", TOKEN_TYPE))
                .withIssuer(settings.issuer())
                .withAudience(settings.audience())
                .withSubject(userId.toString())
                .withClaim(SESSION_CLAIM, sessionId.toString())
                .withJWTId(UUID.randomUUID().toString())
                .withIssuedAt(now)
                .withExpiresAt(now.plus(settings.accessTokenTtl()))
                .sign(algorithm);
    }

    public Optional<AuthenticatedUser> verify(String token) {
        try {
            DecodedJWT jwt = verifier.verify(token);
            if (!TOKEN_TYPE.equals(jwt.getType())) {
                return Optional.empty();
            }
            return Optional.of(new AuthenticatedUser(
                    UUID.fromString(jwt.getSubject()),
                    UUID.fromString(jwt.getClaim(SESSION_CLAIM).asString())));
        } catch (JWTVerificationException | IllegalArgumentException | NullPointerException e) {
            return Optional.empty();
        }
    }
}
```

## Trocar o segredo

Basta alterar `JWT_SECRET` e reiniciar. Os access tokens antigos deixam de valer, o cliente
recebe 401, chama `/refresh` e continua logado, porque o refresh token não depende dessa chave.
Se o segredo **vazou**, troque também e revogue as sessões (capítulo 10).

## Ponto de verificação

```bash
mvn -q compile
```

Próximo: [06. Login, refresh, logout e revogação](06_refresh_logout_revogacao.md)
