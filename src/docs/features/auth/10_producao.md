# 10. Produção

## Imagem Docker

Build em duas etapas, sem ferramentas de compilação na imagem final e sem rodar como root.

**Arquivo:** `Dockerfile`

```dockerfile
FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml .
RUN mvn -q -B dependency:go-offline
COPY src ./src
RUN mvn -q -B -DskipTests package

FROM eclipse-temurin:21-jre
WORKDIR /app
RUN useradd --system --uid 10001 app
COPY --from=build /app/target/*.jar app.jar
USER 10001
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "app.jar"]
```

**Arquivo:** `.dockerignore`

```text
target/
.env
.env.*
.git/
.idea/
deploy/
```

## A pilha completa

```
internet → Caddy (HTTPS, 443) → aplicação (8080, só interna) → PostgreSQL (só interno)
```

Este é um exemplo para **um servidor**. Só o proxy publica portas.

**Arquivo:** `compose.prod.yaml`

```yaml
name: java-auth-api-prod

services:
  proxy:
    image: caddy:2-alpine
    restart: unless-stopped
    environment:
      DOMAIN: ${DOMAIN:?defina DOMAIN}
    ports:
      - "${HTTP_PORT:-80}:80"
      - "${HTTPS_PORT:-443}:443"
    volumes:
      - ./deploy/Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy_data:/data
    depends_on: [app]

  app:
    build: .
    restart: unless-stopped
    # Sem "ports": só o proxy alcança a aplicação.
    environment:
      SPRING_PROFILES_ACTIVE: prod
      JWT_SECRET: ${JWT_SECRET:?defina JWT_SECRET}
      CORS_ALLOWED_ORIGINS: ${CORS_ALLOWED_ORIGINS:?defina CORS_ALLOWED_ORIGINS}
      DB_HOST: db
      DB_NAME: auth_db
      DB_USER: auth_app
      DB_PASSWORD: ${DB_PASSWORD:?defina DB_PASSWORD}
      DB_MIGRATION_USER: auth_owner
      DB_MIGRATION_PASSWORD: ${DB_MIGRATION_PASSWORD:?defina DB_MIGRATION_PASSWORD}
      # O banco está na rede interna deste compose, sem TLS.
      # Com banco em outro servidor, remova esta linha (volta a valer verify-full).
      DB_URL_PARAMS: "?sslmode=disable"
    depends_on:
      db:
        condition: service_healthy

  db:
    image: postgres:17-alpine
    restart: unless-stopped
    environment:
      POSTGRES_DB: auth_db
      POSTGRES_PASSWORD: ${POSTGRES_ADMIN_PASSWORD:?defina POSTGRES_ADMIN_PASSWORD}
      DB_PASSWORD: ${DB_PASSWORD:?defina DB_PASSWORD}
      DB_MIGRATION_PASSWORD: ${DB_MIGRATION_PASSWORD:?defina DB_MIGRATION_PASSWORD}
    volumes:
      - db_data:/var/lib/postgresql/data
      - ./deploy/init-db.sh:/docker-entrypoint-initdb.d/init-db.sh:ro
    healthcheck:
      # -h força TCP: o healthcheck só passa depois que o script de init terminou.
      test: ["CMD-SHELL", "pg_isready -h 127.0.0.1 -U postgres -d auth_db"]
      interval: 5s
      timeout: 5s
      retries: 20

volumes:
  db_data:
  caddy_data:
```

**Arquivo:** `deploy/Caddyfile`

```text
# O Caddy obtém o certificado TLS sozinho, redireciona HTTP para HTTPS e
# substitui qualquer X-Forwarded-For enviado pelo cliente.
{$DOMAIN} {
	request_body {
		max_size 16KB
	}
	reverse_proxy app:8080
}
```

O Caddy obtém e renova o certificado sozinho. Ele também substitui o `X-Forwarded-For` que o
cliente enviar, o que impede forjar o IP para escapar do limite de requisições.

## Dois usuários no banco

O Flyway entra como `auth_owner`, que altera o schema. A aplicação entra como `auth_app`, que só lê
e grava dados: se ela for invadida, não consegue apagar tabelas.

**Arquivo:** `deploy/init-db.sh`

```bash
#!/bin/sh
# Roda uma única vez, quando o volume do banco está vazio.
set -e
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
     -v app_password="$DB_PASSWORD" -v owner_password="$DB_MIGRATION_PASSWORD" <<'SQL'
CREATE ROLE auth_owner LOGIN PASSWORD :'owner_password';   -- altera o schema (Flyway)
CREATE ROLE auth_app   LOGIN PASSWORD :'app_password';     -- só lê e grava dados

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE, CREATE ON SCHEMA public TO auth_owner;
GRANT USAGE ON SCHEMA public TO auth_app;

-- Vale para as tabelas que o auth_owner criar daqui em diante.
ALTER DEFAULT PRIVILEGES FOR ROLE auth_owner IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO auth_app;
ALTER DEFAULT PRIVILEGES FOR ROLE auth_owner IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO auth_app;
SQL
```

O script roda **só com o volume vazio**. Se o banco já existe, execute os comandos à mão.

Os privilégios padrão também alcançam a tabela de controle do Flyway. Depois da primeira subida,
retire o acesso da aplicação a ela:

```bash
docker compose -f compose.prod.yaml --env-file .env.prod exec db psql -U postgres -d auth_db -c "REVOKE ALL ON flyway_schema_history FROM auth_app"
```

## Subir

O comando do `REVOKE` acima é executado depois destes passos.

**Arquivo:** `.env.prod.example`

```text
# Copie para .env.prod (nunca faça commit) e preencha.
DOMAIN=api.exemplo.com
CORS_ALLOWED_ORIGINS=https://app.exemplo.com
# Gere cada um com: openssl rand -base64 32
JWT_SECRET=
POSTGRES_ADMIN_PASSWORD=
DB_PASSWORD=
DB_MIGRATION_PASSWORD=
```

```bash
cp .env.prod.example .env.prod
```

Preencha o `.env.prod` (`DOMAIN` precisa apontar para o servidor, com as portas 80 e 443 abertas):

```bash
chmod +x deploy/init-db.sh
```

```bash
docker compose -f compose.prod.yaml --env-file .env.prod up -d --build
```

```bash
curl https://SEU_DOMINIO/actuator/health
```

Para **ensaiar na sua máquina**, use `DOMAIN=localhost` e `curl -k` (certificado local). Se as
portas 80 e 443 estiverem ocupadas, defina `HTTP_PORT` e `HTTPS_PORT` no `.env.prod`.

## Banco em outro servidor

Em serviços gerenciados, remova o serviço `db`, ajuste `DB_HOST`, crie os dois usuários com os
comandos do `init-db.sh` e apague a linha `DB_URL_PARAMS`: volta a valer `sslmode=verify-full`.
Monte o certificado da autoridade do provedor no contêiner e informe
`DB_URL_PARAMS=?sslmode=verify-full&sslrootcert=/caminho/ca.pem`.

## Variáveis de ambiente

O compose já preenche o perfil e os dados do banco. Fora dele, defina:

| Variável | Observação |
|---|---|
| `SPRING_PROFILES_ACTIVE=prod` | ativa o `application-prod.yml` |
| `JWT_SECRET` | 32 bytes aleatórios, idealmente de um cofre de segredos |
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` | usuário da aplicação |
| `DB_MIGRATION_USER`, `DB_MIGRATION_PASSWORD` | usuário do Flyway |
| `DB_URL_PARAMS` | opcional; o padrão é `?sslmode=verify-full` |
| `CORS_ALLOWED_ORIGINS` | origens do front, separadas por vírgula |

## Outro proxy ou balanceador

Sem HTTPS, senha e tokens viajam em texto puro. O perfil `prod` confia nos cabeçalhos
`X-Forwarded-*` vindos de redes internas, então o seu proxy **precisa sobrescrevê-los**, não
acrescentar. Se o IP chegar errado, todos os usuários dividem o mesmo limite de requisições.

## Checklist antes de publicar

**Segredos e rede**
- [ ] Segredos fora do Git e da imagem; diferentes por ambiente (`.env.prod` com `chmod 600`)
- [ ] HTTPS obrigatório, com redirecionamento de HTTP
- [ ] Banco sem acesso público, com senha forte e TLS (`sslmode=verify-full`) se passar pela rede
- [ ] A aplicação usa o usuário sem permissão de alterar o schema, sem acesso ao histórico do Flyway

**Aplicação**
- [ ] `mvn test` passando no pipeline
- [ ] Limite de requisições também no proxy/WAF (obrigatório com mais de uma instância)
- [ ] Limite de tamanho do corpo da requisição no proxy
- [ ] Apenas `/actuator/health` exposto
- [ ] Verificação de senhas vazadas ligada e com saída de rede liberada

**Operação**
- [ ] Logs centralizados, **sem** senhas, tokens ou cabeçalhos `Authorization`/`Cookie`
- [ ] Alerta para "Senha bloqueada", "Reuso de refresh token" e para picos de 401/429
- [ ] Backup do banco, com restauração testada
- [ ] Relógio do servidor sincronizado (NTP)
- [ ] Atualização automática de dependências (Dependabot ou Renovate)
- [ ] Política de privacidade e exclusão de dados (LGPD)

## Plano de incidente

Vazou o `JWT_SECRET`, ou há suspeita de roubo em massa:

1. Gere um segredo novo e reinicie todas as instâncias.
2. Revogue todas as sessões:
   ```sql
   UPDATE auth_sessions SET revoked_at = now() WHERE revoked_at IS NULL;
   ```
3. Se o banco também vazou, exija troca de senha e avise os usuários e a autoridade competente.

## Problemas comuns

| Sintoma | Causa provável |
|---|---|
| `Could not resolve placeholder 'JWT_SECRET'` | variável ausente; rode na pasta que tem o `.env` |
| `JWT_SECRET precisa ter ao menos 32 bytes` | gere com `openssl rand -base64 32` |
| `Illegal base64 character` | o segredo não está em Base64 |
| `Connection refused` na porta 5432 | `docker compose up -d` |
| `password authentication failed` | o volume guarda a senha antiga; `docker compose down -v` **apaga os dados** |
| `Found non-empty schema(s) ... without schema history table` | o banco já tinha tabelas; em desenvolvimento, recrie o volume |
| `Schema-validation: missing table` | a migration não está em `src/main/resources/db/migration` |
| `/refresh` responde 400 | falta o cabeçalho `X-CSRF-Protection` |
| `/refresh` responde 401 no navegador | falta `credentials: 'include'`, sites diferentes ou cookie `Secure` em HTTP |
| Sessão cai "sozinha" | dois refresh ao mesmo tempo (capítulo 08) |
| `permission denied for table` | tabelas criadas por outro usuário que não o `auth_owner` |
| `The server does not support SSL` | banco sem TLS com o padrão `verify-full` |
| Login certo responde 401 sempre | conta bloqueada por 100 falhas (capítulo 04) |
| Erro de CORS | origem fora de `CORS_ALLOWED_ORIGINS` (protocolo e porta contam) |

## Referências

- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/): senha, autenticação, sessão, CSRF
- [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700): segurança em OAuth 2.0, rotação de refresh token
- [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725): boas práticas de JWT
- [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b.html): regras de senha
- [auth0/java-jwt](https://github.com/auth0/java-jwt)
