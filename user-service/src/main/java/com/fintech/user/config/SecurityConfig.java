package com.fintech.user.config;

import com.fintech.user.repository.UserRepository;
import com.fintech.user.security.JwtService;
import com.fintech.user.security.UserAccessTokenFilter;
import org.springframework.core.annotation.Order;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    @Bean
    @Order(1)
    public SecurityFilterChain userApiSecurity(HttpSecurity http, JwtService jwtService,
                                               UserRepository userRepository) throws Exception {
        return http.securityMatcher("/api/v1/users", "/api/v1/users/**")
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(new UserAccessTokenFilter(jwtService, userRepository),
                        UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .build();
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            .csrf(csrf -> csrf.disable())
            .sessionManagement(session ->
                session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(auth -> auth
                // Auth endpoint'leri açık
                .requestMatchers("/api/v1/auth/**").permitAll()
                // Actuator açık
                .requestMatchers("/actuator/**").permitAll()
                // Gateway bu yolu yayınlamaz; servisler Docker ağı üzerinden doğrudan çağırır.
                .requestMatchers("/api/v1/internal/**").permitAll()
                .anyRequest().authenticated()
            );

        return http.build();
    }
}
