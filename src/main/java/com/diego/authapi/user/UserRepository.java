package com.diego.authapi.user;

import jakarta.persistence.LockModeType;
import jakarta.transaction.Transactional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends JpaRepository<User, UUID> {

    Optional<User> findByEmail(String email);

    boolean existsByEmail(String email);

    /** Serializa login e troca de senha do mesmo usuário. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from User u where u.id = :id")
    Optional<User> findByIdForUpdate(@Param("id") UUID id);

    /**
     * Reserva uma tentativa de senha ANTES de conferi-la. É um único UPDATE, então
     * requisições paralelas não furam o limite. Devolve 0 se a conta está bloqueada.
     */

    @Transactional
    @Modifying
    @Query("""
            update User u set u.failedLoginCount = u.failedLoginCount + 1
            where u.id = :id and u.failedLoginCount < :max
            """)
    int reserveLoginAttempt(@Param("id") UUID id, @Param("max") int max);

    @Transactional
    @Modifying
    @Query("update User u set u.failedLoginCount = 0 where u.id = :id")
    void resetLoginAttempts(@Param("id") UUID id);

}
