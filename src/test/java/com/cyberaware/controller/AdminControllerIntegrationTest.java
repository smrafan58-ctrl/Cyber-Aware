package com.cyberaware.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.forwardedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "scanner.live-probe.enabled=false",
        "admin.username=admin",
        "admin.password=admin123"
})
class AdminControllerIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void adminPageShouldForwardToAdminHtml() throws Exception {
        mockMvc.perform(get("/admin"))
                .andExpect(status().isOk())
                .andExpect(forwardedUrl("/admin.html"));
    }

    @Test
    void unauthenticatedAdminEndpointsShouldReturn401() throws Exception {
        mockMvc.perform(get("/api/admin/scans"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/admin/overview"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/admin/blacklist"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/api/admin/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"admin\",\"password\":\"wrong\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void authenticatedAdminShouldViewFilterExportAndDeleteEntriesAndManageBlacklist() throws Exception {
        // 1. Seed a scan entry via public /api/scan
        MvcResult scanResult = mockMvc.perform(post("/api/scan")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"http://secure-kyc-update-sbi.com/login\"}"))
                .andExpect(status().isOk())
                .andReturn();
        long scanId = objectMapper.readTree(scanResult.getResponse().getContentAsString()).get("scanId").asLong();

        // 2. Sign in to Admin Portal
        MvcResult loginResult = mockMvc.perform(post("/api/admin/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"admin\",\"password\":\"admin123\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(jsonPath("$.username", is("admin")))
                .andReturn();
        String token = objectMapper.readTree(loginResult.getResponse().getContentAsString()).get("token").asText();

        // 3. View overview & scan entries
        mockMvc.perform(get("/api/admin/overview")
                        .header("X-Admin-Token", token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalScans", greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.blacklistedDomains", greaterThanOrEqualTo(5)));

        mockMvc.perform(get("/api/admin/scans")
                        .param("riskLevel", "HIGH")
                        .param("q", "secure-kyc")
                        .header("X-Admin-Token", token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$", hasSize(greaterThanOrEqualTo(1))))
                .andExpect(jsonPath("$[0].domain", is("secure-kyc-update-sbi.com")));

        // 4. Export CSV
        mockMvc.perform(get("/api/admin/scans/export")
                        .header("X-Admin-Token", token))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Disposition", containsString("cyberaware-scan-entries.csv")))
                .andExpect(content().string(containsString("secure-kyc-update-sbi.com")));

        // 5. Delete specific scan entry
        mockMvc.perform(delete("/api/admin/scans/{id}", scanId)
                        .header("X-Admin-Token", token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deletedId", is((int) scanId)));

        // 6. Add and delete blacklist domain
        MvcResult addBlRes = mockMvc.perform(post("/api/admin/blacklist")
                        .header("X-Admin-Token", token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"domain\":\"https://admin-test-phish.xyz/login\",\"threatCategory\":\"Phishing\",\"reason\":\"Admin test\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.domain", is("admin-test-phish.xyz")))
                .andReturn();
        JsonNode blNode = objectMapper.readTree(addBlRes.getResponse().getContentAsString());
        long blId = blNode.get("id").asLong();

        mockMvc.perform(delete("/api/admin/blacklist/{id}", blId)
                        .header("X-Admin-Token", token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.deletedId", is((int) blId)));

        // 7. Logout invalidates token
        mockMvc.perform(post("/api/admin/logout")
                        .header("X-Admin-Token", token))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api/admin/session")
                        .header("X-Admin-Token", token))
                .andExpect(status().isUnauthorized());

        assertThat(token).isNotBlank();
    }
}
