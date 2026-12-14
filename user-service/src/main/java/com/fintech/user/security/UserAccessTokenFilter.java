package com.fintech.user.security;

import com.fintech.user.entity.User;
import com.fintech.user.repository.UserRepository;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

/** The User API provides only a signed access token and an active user record identifier. */
@RequiredArgsConstructor
public class UserAccessTokenFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final UserRepository userRepository;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        UserActor actor = null;
        if (header != null && header.startsWith("Bearer ")) {
            try {
                actor = authenticate(header.substring(7));
            } catch (JwtException | IllegalArgumentException invalidToken) {
                // Eksik, bozuk ve süresi dolmuş token'lar aynı yanıtı alır.
            }
        }
        if (actor == null) {
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            return;
        }
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(UsernamePasswordAuthenticationToken.authenticated(actor, null, List.of()));
        SecurityContextHolder.setContext(context);
        chain.doFilter(request, response);
    }

    private UserActor authenticate(String token) {
        Claims claims = jwtService.parseAccessToken(token);
        Long id = claims.get("userId", Long.class);
        if (id == null || claims.getExpiration() == null) {
            return null;
        }
        User user = userRepository.findById(id).orElse(null);
        if (user == null || !"ACTIVE".equals(user.getStatus()) || !user.getUsername().equals(claims.getSubject())
                || !user.getRole().name().equals(claims.get("role", String.class))) {
            return null;
        }
        return new UserActor(id, user.getUsername(), user.getRole());
    }
}
