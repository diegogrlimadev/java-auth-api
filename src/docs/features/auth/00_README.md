# Tutorial: API de autenticação com Spring Boot, JWT, refresh token e logout

Este guia leva o projeto do estado atual (só a classe principal e o Postgres) até uma API
de autenticação completa. Todo o código foi compilado e testado antes de entrar aqui
(Java 21, Spring Boot 4.2.1, PostgreSQL 17, java-jwt 4.6.2).

## Como seguir

Faça os capítulos **na ordem**. Cada bloco que começa com **Arquivo:** contém o arquivo
inteiro: crie (ou substitua) e cole. Os caminhos são relativos à pasta
`backend/java-auth-api`, e os comandos são executados nela. No fim dos capítulos há um
**Ponto de verificação**: só avance se ele passar.

| # | Capítulo | O que você aprende |
|---|----------|--------------------|
| 01 | [Modelagem de dados](01_modelagem_dados.md) | usuários, sessões e refresh tokens |
| 02 | [Setup do projeto](02_setup_projeto.md) | dependências e configuração segura |
| 03 | [Entidades, repositórios e erros](03_entidades_e_erros.md) | persistência e respostas de erro |
| 04 | [Cadastro e senha](04_cadastro_e_senha.md) | hash, salt, Argon2id |
| 05 | [JWT](05_jwt.md) | access token com a biblioteca da Auth0 |
| 06 | [Login, refresh, logout e revogação](06_refresh_logout_revogacao.md) | o coração do sistema |
| 07 | [Spring Security](07_spring_security.md) | filtro, rotas, CORS, limite de tentativas |
| 08 | [HttpOnly, XSS, CSRF e front-end](08_cookies_xss_csrf.md) | onde guardar cada token |
| 09 | [Testes](09_testes.md) | provar que as regras valem |
| 10 | [Produção](10_producao.md) | deploy, checklist, problemas comuns |

## Visão geral

Há dois tokens, com papéis diferentes:

| | Access token | Refresh token |
|---|---|---|
| Formato | JWT assinado | texto aleatório (opaco) |
| Vida | 10 minutos | 7 dias sem uso, 30 dias no máximo |
| Vai em | cabeçalho `Authorization: Bearer` | cookie `HttpOnly` |
| No cliente | só na memória do JavaScript | o JavaScript não enxerga |
| No servidor | não é guardado | guardado só o hash SHA-256 |
| Serve para | acessar a API | obter um novo par de tokens |

```mermaid
sequenceDiagram
    participant C as Cliente
    participant A as API
    participant D as Banco
    C->>A: POST /api/users (nome, e-mail, senha)
    A->>D: grava o usuário com hash Argon2id
    C->>A: POST /api/auth/login
    A->>D: confere o hash, cria a sessão e o refresh token
    A-->>C: access token (JSON) + refresh token (cookie HttpOnly)
    C->>A: GET /api/users/me (Bearer)
    A->>D: a sessão continua ativa?
    A-->>C: dados do usuário
    Note over C,A: 10 minutos depois o access token expira
    C->>A: POST /api/auth/refresh (cookie)
    A->>D: marca o token como usado e cria outro
    A-->>C: novo access token + novo cookie
    C->>A: POST /api/auth/logout (cookie)
    A->>D: revoga a sessão
    A-->>C: apaga o cookie
```

## Endpoints

| Método e rota | Precisa de | Sucesso | Erros comuns |
|---|---|---|---|
| `POST /api/users` | nada | 201 | 400, 409, 429 |
| `POST /api/auth/login` | nada | 200 | 400, 401, 429 |
| `POST /api/auth/refresh` | cookie + `X-CSRF-Protection` | 200 | 400, 401, 429 |
| `POST /api/auth/logout` | cookie + `X-CSRF-Protection` | 204 | 400 (sem limite por IP) |
| `POST /api/auth/logout-all` | access token | 204 | 401 |
| `GET /api/users/me` | access token | 200 | 401 |
| `PUT /api/users/me/password` | access token | 204 | 400, 401, 429 |

Qualquer rota pode responder 500 com uma mensagem genérica; o detalhe fica só no log.

## O que este tutorial não cobre

Antes de abrir o cadastro ao público, avalie o que falta. Nada disto está implementado:

- **Verificação de e-mail**: hoje qualquer pessoa cadastra o e-mail de outra.
- **Recuperação de senha** ("esqueci minha senha").
- **Segundo fator (MFA/passkeys)**, importante para contas sensíveis.
- **Perfis e permissões** (roles): todo usuário autenticado tem o mesmo acesso.
- **Limite de requisições distribuído**: o contador por IP vale por instância.
- **Desbloqueio de conta pelo próprio usuário**: depois de 100 falhas seguidas, só via SQL.

Se o produto precisar de login social, SSO ou várias aplicações, considere um provedor de
identidade pronto (Keycloak, Auth0, Spring Authorization Server) em vez de evoluir este.
