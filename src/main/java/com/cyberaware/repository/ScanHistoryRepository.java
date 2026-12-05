package com.cyberaware.repository;

import java.util.List;

import com.cyberaware.model.ScanHistory;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

/**
 * Data access repository for persisted URL scan history entries.
 */
@Repository
public interface ScanHistoryRepository extends JpaRepository<ScanHistory, Long> {

    List<ScanHistory> findTop5ByOrderByScannedAtDescIdDesc();

    List<ScanHistory> findAllByOrderByScannedAtDescIdDesc();

    long countByRiskLevel(String riskLevel);

    long countByThreatCategory(String threatCategory);

    long countByBlacklistStatus(String blacklistStatus);
}
