package com.fintech.user.controller;

import com.fintech.common.enums.UserRole;
import com.fintech.user.entity.User;
import com.fintech.user.repository.UserRepository;
import com.fintech.user.security.JwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@Testcontainers
@AutoConfigureMockMvc
@SpringBootTest(properties = {
        "spring.jpa.hibernate.ddl-auto=create",
        "spring.cloud.discovery.enabled=false",
        "eureka.client.enabled=false",
        "spring.data.redis.password=test",
        "jwt.access-secret=integration-test-access-key-at-least-32-bytes",
        "jwt.refresh-secret=integration-test-refresh-key-at-least-32-bytes"
})
class UserAuthorizationIntegrationTest {

    private static final String USERS = "/api/v1/users";

    @Container
    static final PostgreSQLContainer<?> DATABASE = new PostgreSQLContainer<>("postgres:16-alpine")
            .withInitScript("sql/user-test-schemas.sql");

    @DynamicPropertySource
    static void databaseProperties(DynamicPropertyRegistry properties) {
        properties.add("spring.datasource.url", DATABASE::getJdbcUrl);
        properties.add("spring.datasource.username", DATABASE::getUsername);
        properties.add("spring.datasource.password", DATABASE::getPassword);
    }

    @Autowired MockMvc mvc;
    @Autowired JwtService jwt;
    @Autowired UserRepository users;
    @Autowired JdbcTemplate db;

    private User ayse;
    private User mehmet;
    private User analyst;
    private User admin;

    @BeforeEach
    void createUsers() {
        db.update("delete from audit_service.audit_logs");
        users.deleteAll();
        ayse = user("ayse", UserRole.USER);
        mehmet = user("mehmet", UserRole.USER);
        analyst = user("analyst", UserRole.ANALYST);
        admin = user("admin", UserRole.ADMIN);
    }

    @Test
    void customerCannotAccessAnotherProfileOrDeactivateAnyUser() throws Exception {
        as(ayse, get(USERS + "/{id}", mehmet.getId())).andExpect(status().isForbidden());
        as(ayse, update(mehmet, "{\"phoneNumber\":\"changed\"}")).andExpect(status().isForbidden());
        as(ayse, delete(USERS + "/{id}", mehmet.getId())).andExpect(status().isForbidden());
        as(ayse, delete(USERS + "/{id}", admin.getId())).andExpect(status().isForbidden());
        as(ayse, delete(USERS + "/{id}", ayse.getId())).andExpect(status().isForbidden());

        User target = users.findById(mehmet.getId()).orElseThrow();
        assertThat(target.getPhoneNumber()).isEqualTo("111");
        assertThat(target.getStatus()).isEqualTo("ACTIVE");
        assertThat(users.findById(admin.getId()).orElseThrow().getStatus()).isEqualTo("ACTIVE");
        assertThat(auditCount()).isZero();
    }

    @Test
    void customerCanReadOwnProfileAndOnlyChangeAllowedFields() throws Exception {
        as(ayse, update(ayse, """
                {"firstName":"Ayşe","lastName":"Yılmaz","phoneNumber":"222",
                 "role":"ADMIN","status":"BLOCKED","email":"new@example.test","password":"changed"}
                """)).andExpect(status().isOk());
        as(ayse, get(USERS + "/{id}", ayse.getId()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.firstName").value("Ayşe"))
                .andExpect(jsonPath("$.data.lastName").value("Yılmaz"));
        User updated = users.findById(ayse.getId()).orElseThrow();
        assertThat(updated.getPhoneNumber()).isEqualTo("222");
        assertThat(updated.getRole()).isEqualTo(UserRole.USER);
        assertThat(updated.getStatus()).isEqualTo("ACTIVE");
        assertThat(updated.getEmail()).isEqualTo(ayse.getEmail());
        assertThat(updated.getPasswordHash()).isEqualTo(ayse.getPasswordHash());
    }

    @Test
    void directoryIsStaffOnlyAndAnalystCannotManageAnotherUser() throws Exception {
        as(ayse, get(USERS)).andExpect(status().isForbidden());
        as(ayse, get(USERS + "/username/mehmet")).andExpect(status().isForbidden());
        as(ayse, get(USERS + "/{id}/exists", mehmet.getId())).andExpect(status().isForbidden());
        for (User employee : new User[]{analyst, admin}) {
            as(employee, get(USERS)).andExpect(status().isOk());
            as(employee, get(USERS + "/username/mehmet")).andExpect(status().isOk())
                    .andExpect(jsonPath("$.data.id").value(mehmet.getId()));
            as(employee, get(USERS + "/{id}/exists", mehmet.getId()))
                    .andExpect(status().isOk()).andExpect(content().string("true"));
            as(employee, get(USERS + "/{id}", mehmet.getId())).andExpect(status().isOk());
        }
        as(analyst, update(mehmet, "{\"firstName\":\"other\"}")).andExpect(status().isForbidden());
        as(analyst, delete(USERS + "/{id}", mehmet.getId())).andExpect(status().isForbidden());
        assertThat(users.findById(mehmet.getId()).orElseThrow().getStatus()).isEqualTo("ACTIVE");
        assertThat(auditCount()).isZero();
    }

    @Test
    void deactivationRecordsActorAndTargetOnceAndClosesUserApiAccess() throws Exception {
        String oldToken = jwt.generateAccessToken(mehmet);
        as(admin, delete(USERS + "/{id}", mehmet.getId())).andExpect(status().isOk());
        as(admin, delete(USERS + "/{id}", mehmet.getId())).andExpect(status().isOk());
        assertThat(users.findById(mehmet.getId()).orElseThrow().getStatus()).isEqualTo("INACTIVE");
        assertThat(auditCount()).isOne();
        assertThat(db.queryForObject("""
                select count(*) from audit_service.audit_logs
                where action='USER_DEACTIVATED' and actor_user_id=? and actor_role='ADMIN'
                  and actor_username=? and resource_type='USER' and resource_id=? and service_name='user-service'
                """, Integer.class, admin.getId(), admin.getUsername(), mehmet.getId().toString())).isOne();
        mvc.perform(get(USERS + "/{id}", mehmet.getId()).header(HttpHeaders.AUTHORIZATION, "Bearer " + oldToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void onlyAccessTokensSupplyIdentity() throws Exception {
        mvc.perform(get(USERS).header("X-User-Role", "ADMIN").header("X-User-Id", admin.getId()))
                .andExpect(status().isUnauthorized());
        as(ayse, get(USERS).header("X-User-Role", "ADMIN").header("X-User-Id", admin.getId()))
                .andExpect(status().isForbidden());
        String refresh = jwt.generateRefreshToken(admin, UUID.randomUUID(), UUID.randomUUID());
        mvc.perform(get(USERS).header(HttpHeaders.AUTHORIZATION, "Bearer " + refresh))
                .andExpect(status().isUnauthorized());
    }

    private User user(String username, UserRole role) {
        return users.save(User.builder().username(username).email(username + "@example.test")
                .phoneNumber("111").passwordHash("unused-test-hash").role(role).build());
    }

    private ResultActions as(User actor, MockHttpServletRequestBuilder request) throws Exception {
        return mvc.perform(request.header(HttpHeaders.AUTHORIZATION, "Bearer " + jwt.generateAccessToken(actor)));
    }

    private MockHttpServletRequestBuilder update(User target, String json) {
        return put(USERS + "/{id}", target.getId()).contentType(MediaType.APPLICATION_JSON).content(json);
    }

    private int auditCount() {
        return db.queryForObject("select count(*) from audit_service.audit_logs", Integer.class);
    }
}
