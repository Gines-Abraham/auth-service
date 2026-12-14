package com.auth.service.dto;

public record AuthResponse(

        String accessToken,
        String tokenType,
        long expiresIn

) {
}
