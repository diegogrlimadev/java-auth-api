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
