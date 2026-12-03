package com.cyberaware;

import java.time.Duration;
import java.util.List;

import com.cyberaware.model.BlacklistedUrl;
import com.cyberaware.repository.BlacklistedUrlRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.web.client.RestTemplateBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.web.client.RestTemplate;

/**
 * Entry point for the CyberAware URL Security Scanner.
 */
@SpringBootApplication
public class CyberAwareApplication {

    private static final Logger logger = LoggerFactory.getLogger(CyberAwareApplication.class);

    public static void main(String[] args) {
        SpringApplication.run(CyberAwareApplication.class, args);
    }

    /**
     * Shared RestTemplate with bounded timeouts so external Google Safe Browsing
     * lookups fail gracefully without blocking URL scans.
     */
    @Bean
    public RestTemplate restTemplate(RestTemplateBuilder builder) {
        return builder
                .setConnectTimeout(Duration.ofSeconds(4))
                .setReadTimeout(Duration.ofSeconds(5))
                .build();
    }

    /**
     * Seeds 5 sample malicious/phishing domains into BlacklistedUrl on startup
     * when the table is empty.
     */
    @Bean
    public CommandLineRunner seedBlacklistDomains(BlacklistedUrlRepository repository) {
        return args -> {
            if (repository.count() > 0) {
                return;
            }
            List<BlacklistedUrl> seedEntries = List.of(
                    new BlacklistedUrl(
                            "secure-kyc-update-sbi.com",
                            "Phishing",
                            "Lookalike banking KYC phishing URL harvesting credentials",
                            "SYSTEM_SEED"),
                    new BlacklistedUrl(
                            "paypal-security-verify.xyz",
                            "Phishing",
                            "Credential harvesting phishing domain impersonating PayPal",
                            "SYSTEM_SEED"),
                    new BlacklistedUrl(
                            "electricity-bill-update-apk.xyz",
                            "Malware",
                            "Malicious APK payload distribution domain",
                            "SYSTEM_SEED"),
                    new BlacklistedUrl(
                            "hdfc-reward-points-claim.net",
                            "Phishing",
                            "Fake banking reward redemption site stealing card details",
                            "SYSTEM_SEED"),
                    new BlacklistedUrl(
                            "login-microsoft-support.top",
                            "Unwanted Software",
                            "Deceptive tech-support and unwanted remote software URL",
                            "SYSTEM_SEED")
            );
            repository.saveAll(seedEntries);
            logger.info("Seeded {} sample malicious domains into BlacklistedUrl repository.", seedEntries.size());
        };
    }
}
