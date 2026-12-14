package com.fintech.user.service;

import com.fintech.common.audit.AuditAction;
import com.fintech.common.audit.AuditLogEntry;
import com.fintech.common.audit.AuditLogService;
import com.fintech.common.dto.internal.UserSnapshot;
import com.fintech.common.exception.ResourceNotFoundException;
import com.fintech.user.dto.AuthDto;
import com.fintech.user.entity.User;
import com.fintech.user.repository.UserRepository;
import com.fintech.user.security.UserActor;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Slf4j
@Service
@RequiredArgsConstructor
public class UserService {

    private final UserRepository userRepository;

    private final AuditLogService auditLogService;

    public AuthDto.UserInfo getUserById(Long id, UserActor actor) {
        if (!actor.canReadDirectory()) {
            actor.requireOwner(id);
        }
        User user = userRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Kullanıcı", "id", id));
        return toUserInfo(user);
    }

    public AuthDto.UserInfo getUserByUsername(String username, UserActor actor) {
        actor.requireDirectoryAccess();
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new ResourceNotFoundException("Kullanıcı", "username", username));
        return toUserInfo(user);
    }

    public List<AuthDto.UserInfo> getAllUsers(UserActor actor) {
        actor.requireDirectoryAccess();
        return userRepository.findAll().stream()
                .map(this::toUserInfo)
                .toList();
    }

    @Transactional
    public AuthDto.UserInfo updateUser(Long id, AuthDto.ProfileUpdateRequest request, UserActor actor) {
        actor.requireOwner(id);
        User user = userRepository.findByIdForUpdate(id)
                .orElseThrow(() -> new ResourceNotFoundException("Kullanıcı", "id", id));

        if (request.firstName() != null) user.setFirstName(request.firstName());
        if (request.lastName() != null) user.setLastName(request.lastName());
        if (request.phoneNumber() != null) user.setPhoneNumber(request.phoneNumber());

        user = userRepository.save(user);
        log.info("Kullanıcı güncellendi: {}", user.getUsername());
        return toUserInfo(user);
    }

    @Transactional
    public void deleteUser(Long id, UserActor actor, String clientIp) {
        actor.requireDeactivationPermission();
        User user = userRepository.findByIdForUpdate(id)
                .orElseThrow(() -> new ResourceNotFoundException("Kullanıcı", "id", id));
        if ("INACTIVE".equals(user.getStatus())) {
            return;
        }
        user.setStatus("INACTIVE");
        auditLogService.recordInCurrentTransaction(AuditLogEntry.builder()
                .actorUserId(actor.id())
                .actorUsername(actor.username())
                .actorRole(actor.role().name())
                .action(AuditAction.USER_DEACTIVATED)
                .resourceType("USER")
                .resourceId(id.toString())
                .serviceName("user-service")
                .httpMethod("DELETE")
                .clientIp(clientIp)
                .build());
        log.info("Kullanıcı deaktif edildi: {}", user.getUsername());
    }

    public boolean existsById(Long id, UserActor actor) {
        actor.requireDirectoryAccess();
        return userRepository.existsById(id);
    }

    public UserSnapshot getInternalUserSnapshot(Long id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Kullanıcı", "id", id));
        String fullName = String.join(" ",
                        user.getFirstName() == null ? "" : user.getFirstName().trim(),
                        user.getLastName() == null ? "" : user.getLastName().trim())
                .trim();
        return UserSnapshot.builder()
                .userId(user.getId())
                .username(user.getUsername())
                .displayName(fullName.isBlank() ? user.getUsername() : fullName)
                .build();
    }

    private AuthDto.UserInfo toUserInfo(User user) {
        return AuthDto.UserInfo.builder()
                .id(user.getId())
                .username(user.getUsername())
                .email(user.getEmail())
                .firstName(user.getFirstName())
                .lastName(user.getLastName())
                .role(user.getRole().name())
                .build();
    }
}
