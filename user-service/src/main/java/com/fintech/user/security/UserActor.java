package com.fintech.user.security;

import com.fintech.common.enums.UserRole;
import com.fintech.common.exception.ForbiddenException;

public record UserActor(Long id, String username, UserRole role) {

    public boolean canReadDirectory() {
        return role == UserRole.ANALYST || role == UserRole.ADMIN;
    }

    public void requireDirectoryAccess() {
        if (!canReadDirectory()) {
            throw new ForbiddenException();
        }
    }

    public void requireOwner(Long profileId) {
        if (!id.equals(profileId)) {
            throw new ForbiddenException();
        }
    }

    public void requireDeactivationPermission() {
        if (role != UserRole.ADMIN) {
            throw new ForbiddenException();
        }
    }
}
