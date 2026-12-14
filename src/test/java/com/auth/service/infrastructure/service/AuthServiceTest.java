package com.auth.service.infrastructure.service;

import com.auth.service.config.JwtService;
import com.auth.service.domain.Role;
import com.auth.service.dto.AuthResponse;
import com.auth.service.dto.LoginRequest;
import com.auth.service.dto.RegisterRequest;
import com.auth.service.dto.UserDocument;
import com.auth.service.infrastructure.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import reactor.core.publisher.Mono;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private UserRepository repository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private JwtService jwtService;

    @InjectMocks
    private AuthService authService;

    @Test
    void registerSavesUserWithEncodedPasswordAndCustomerRole() {
        UserDocument savedUser = new UserDocument(
                null, "alice", "encoded-password", Set.of(Role.CUSTOMER), true
        );
        when(repository.existsByUsername("alice")).thenReturn(Mono.just(false));
        when(passwordEncoder.encode("my-secure-password")).thenReturn("encoded-password");
        when(repository.save(any(UserDocument.class))).thenReturn(Mono.just(savedUser));

        authService.register(new RegisterRequest("alice", "my-secure-password")).block();

        ArgumentCaptor<UserDocument> userCaptor = ArgumentCaptor.forClass(UserDocument.class);
        verify(repository).save(userCaptor.capture());
        UserDocument savedUsers = userCaptor.getValue();
        assertEquals("alice", savedUsers.username());
        assertEquals("encoded-password", savedUsers.password());
        assertEquals(Set.of(Role.CUSTOMER), savedUsers.roles());
        assertTrue(savedUsers.enabled());
        assertNull(savedUsers.id());
    }

    @Test
    void registerRejectsAnExistingUsername() {
        when(repository.existsByUsername("alice")).thenReturn(Mono.just(true));

        IllegalArgumentException exception = assertThrows(
                IllegalArgumentException.class,
                () -> authService.register(new RegisterRequest("alice", "my-secure-password")).block()
        );

        assertEquals("El usuario ya existe", exception.getMessage());
    }

    @Test
    void loginReturnsBearerTokenForValidCredentials() {
        UserDocument user = activeUser();
        when(repository.findByUsername("alice")).thenReturn(Mono.just(user));
        when(passwordEncoder.matches("my-secure-password", "encoded-password")).thenReturn(true);
        when(jwtService.generateToken(user)).thenReturn("jwt-token");

        AuthResponse response = authService.login(
                new LoginRequest("alice", "my-secure-password")
        ).block();

        assertEquals(new AuthResponse("jwt-token", "Bearer", 3600), response);
    }

    @Test
    void loginRejectsUnknownUsername() {
        when(repository.findByUsername("alice")).thenReturn(Mono.empty());

        assertThrows(
                BadCredentialsException.class,
                () -> authService.login(new LoginRequest("alice", "wrong-password")).block()
        );
    }

    @Test
    void loginRejectsInvalidPassword() {
        when(repository.findByUsername("alice")).thenReturn(Mono.just(activeUser()));
        when(passwordEncoder.matches("wrong-password", "encoded-password")).thenReturn(false);

        assertThrows(
                BadCredentialsException.class,
                () -> authService.login(new LoginRequest("alice", "wrong-password")).block()
        );
    }

    @Test
    void loginRejectsDisabledUserEvenWhenPasswordIsValid() {
        UserDocument disabledUser = new UserDocument(
                "user-id", "alice", "encoded-password", Set.of(Role.CUSTOMER), false
        );
        when(repository.findByUsername("alice")).thenReturn(Mono.just(disabledUser));
        when(passwordEncoder.matches("my-secure-password", "encoded-password")).thenReturn(true);

        assertThrows(
                BadCredentialsException.class,
                () -> authService.login(new LoginRequest("alice", "my-secure-password")).block()
        );
    }

    private UserDocument activeUser() {
        return new UserDocument(
                "user-id", "alice", "encoded-password", Set.of(Role.CUSTOMER), true
        );
    }
}
