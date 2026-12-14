package com.auth.service.infrastructure.controller;

import com.auth.service.dto.AuthResponse;
import com.auth.service.dto.LoginRequest;
import com.auth.service.dto.RegisterRequest;
import com.auth.service.infrastructure.service.AuthService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import reactor.core.publisher.Mono;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthControllerTest {

    @Mock
    private AuthService authService;

    @InjectMocks
    private AuthController authController;

    @Test
    void registerReturnsCreatedAfterSuccessfulRegistration() {
        RegisterRequest request = new RegisterRequest("alice", "my-secure-password");
        when(authService.register(request)).thenReturn(Mono.empty());

        var response = authController.register(request).block();

        assertEquals(HttpStatus.CREATED, response.getStatusCode());
        assertNull(response.getBody());
        verify(authService).register(request);
    }

    @Test
    void loginReturnsSuccessfulResponse() {
        LoginRequest request = new LoginRequest("alice", "my-secure-password");
        AuthResponse authResponse = new AuthResponse("jwt-token", "Bearer", 3600);
        when(authService.login(request)).thenReturn(Mono.just(authResponse));

        var response = authController.login(request).block();

        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertEquals(authResponse, response.getBody());
        verify(authService).login(request);
    }
}
