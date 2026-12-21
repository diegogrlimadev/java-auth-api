# java-auth-api

Back-end Spring Boot 3 com Java 21 e PostgreSQL.

## Banco de dados
    docker compose up -d      # sobe o PostgreSQL
    docker compose down       # para (use -v para apagar os dados)

Opcional: `cp .env.example .env` para mudar nome/usuário/senha.

## Aplicação
    mvn spring-boot:run
Health check: http://localhost:8080/actuator/health
