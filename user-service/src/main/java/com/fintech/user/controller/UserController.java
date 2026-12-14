package com.fintech.user.controller;

import com.fintech.common.dto.response.ApiResponse;
import com.fintech.user.dto.AuthDto;
import com.fintech.user.service.UserService;
import com.fintech.user.security.UserActor;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/users")
@RequiredArgsConstructor
public class UserController {

    private final UserService userService;

    @GetMapping("/{id}")
    public ResponseEntity<ApiResponse<AuthDto.UserInfo>> getUserById(
            @PathVariable Long id, @AuthenticationPrincipal UserActor actor) {
        return ResponseEntity.ok(ApiResponse.success(userService.getUserById(id, actor)));
    }

    @GetMapping("/username/{username}")
    public ResponseEntity<ApiResponse<AuthDto.UserInfo>> getUserByUsername(
            @PathVariable String username, @AuthenticationPrincipal UserActor actor) {
        return ResponseEntity.ok(ApiResponse.success(userService.getUserByUsername(username, actor)));
    }

    @GetMapping
    public ResponseEntity<ApiResponse<List<AuthDto.UserInfo>>> getAllUsers(@AuthenticationPrincipal UserActor actor) {
        return ResponseEntity.ok(ApiResponse.success(userService.getAllUsers(actor)));
    }

    @PutMapping("/{id}")
    public ResponseEntity<ApiResponse<AuthDto.UserInfo>> updateUser(
            @PathVariable Long id,
            @Valid @RequestBody AuthDto.ProfileUpdateRequest request,
            @AuthenticationPrincipal UserActor actor) {
        return ResponseEntity.ok(ApiResponse.success(userService.updateUser(id, request, actor), "Kullanıcı güncellendi"));
    }

    @DeleteMapping("/{id}")
    public ResponseEntity<ApiResponse<Void>> deleteUser(
            @PathVariable Long id, @AuthenticationPrincipal UserActor actor, HttpServletRequest request) {
        userService.deleteUser(id, actor, request.getRemoteAddr());
        return ResponseEntity.ok(ApiResponse.success(null, "User has been deactivated"));
    }

    @GetMapping("/{id}/exists")
    public ResponseEntity<Boolean> existsById(
            @PathVariable Long id, @AuthenticationPrincipal UserActor actor) {
        return ResponseEntity.ok(userService.existsById(id, actor));
    }
}
