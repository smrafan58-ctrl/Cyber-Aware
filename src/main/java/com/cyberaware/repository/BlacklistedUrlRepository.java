package com.cyberaware.repository;

import java.util.List;
import java.util.Optional;

import com.cyberaware.model.BlacklistedUrl;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

/**
 * Data access repository for custom blacklisted domains.
 */
@Repository
public interface BlacklistedUrlRepository extends JpaRepository<BlacklistedUrl, Long> {

    Optional<BlacklistedUrl> findByDomainIgnoreCase(String domain);

    boolean existsByDomainIgnoreCase(String domain);

    List<BlacklistedUrl> findAllByOrderByReportedAtDesc();
}
