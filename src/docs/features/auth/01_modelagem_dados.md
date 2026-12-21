# 01. Modelagem de dados

```
users 1 ──── N auth_sessions 1 ──── N refresh_tokens
```

- **users**: quem é a pessoa. A senha nunca é guardada, só o hash.
- **auth_sessions**: um login em um dispositivo. Celular e notebook são duas sessões.
  Revogar a sessão é o logout.
- **refresh_tokens**: a corrente de tokens de uma sessão. A cada renovação, o token atual é
  marcado como usado e nasce outro. Guardar os usados permite detectar roubo (capítulo 06).

## Decisões

| Decisão | Por quê |
|---|---|
| UUID como id | ids sequenciais são adivinháveis e revelam quantos usuários existem |
| `UNIQUE (email)` e e-mail em minúsculas | a regra vale mesmo com duas requisições simultâneas |
| `password_hash VARCHAR(255)` | cabe o hash com o prefixo do algoritmo |
| `failed_login_count` em `users` | limite de falhas por conta, igual em todas as instâncias |
| guardar `token_hash`, não o token | quem vazar o banco não consegue usar as sessões |
| `TIMESTAMPTZ` | instantes em UTC, sem ambiguidade de fuso |
| Flyway em vez de `ddl-auto: update` | mudanças de schema versionadas, revisáveis e previsíveis |

## Migration

O Flyway executa os arquivos `V<número>__<descrição>.sql` uma única vez, em ordem. Depois de
aplicado, **nunca edite** um arquivo: crie o `V2__...`.

**Arquivo:** `src/main/resources/db/migration/V1__create_auth_tables.sql`

```sql
CREATE TABLE users (
    id            UUID PRIMARY KEY,
    name          VARCHAR(100) NOT NULL,
    email         VARCHAR(254) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    enabled       BOOLEAN      NOT NULL DEFAULT TRUE,
    failed_login_count INTEGER NOT NULL DEFAULT 0,  -- falhas consecutivas
    created_at    TIMESTAMPTZ  NOT NULL,
    updated_at    TIMESTAMPTZ  NOT NULL,
    CONSTRAINT uk_users_email UNIQUE (email),
    CONSTRAINT ck_users_email_lowercase CHECK (email = lower(email))
);

-- Uma sessão = um login em um dispositivo. É o que o logout revoga.
CREATE TABLE auth_sessions (
    id         UUID PRIMARY KEY,
    user_id    UUID        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,   -- limite absoluto
    revoked_at TIMESTAMPTZ
);
CREATE INDEX ix_auth_sessions_user ON auth_sessions (user_id);
CREATE INDEX ix_auth_sessions_expires ON auth_sessions (expires_at);

-- Cada renovação gera uma linha nova; as antigas ficam marcadas como usadas.
CREATE TABLE refresh_tokens (
    id         UUID PRIMARY KEY,
    session_id UUID        NOT NULL REFERENCES auth_sessions (id) ON DELETE CASCADE,
    token_hash CHAR(64)    NOT NULL,   -- SHA-256 em hexadecimal
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,   -- limite por inatividade
    used_at    TIMESTAMPTZ,
    CONSTRAINT uk_refresh_tokens_hash UNIQUE (token_hash)
);
CREATE INDEX ix_refresh_tokens_session ON refresh_tokens (session_id);
```

Próximo: [02. Setup do projeto](02_setup_projeto.md)
