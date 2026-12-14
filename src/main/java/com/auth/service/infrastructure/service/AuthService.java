package com.auth.service.infrastructure.service;

import com.auth.service.config.JwtService;
import com.auth.service.domain.Role;
import com.auth.service.dto.AuthResponse;
import com.auth.service.dto.LoginRequest;
import com.auth.service.dto.RegisterRequest;
import com.auth.service.dto.UserDocument;
import com.auth.service.infrastructure.repository.UserRepository;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.Set;

@Service
public class AuthService {

    private final UserRepository repository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;

    public AuthService(
            UserRepository repository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService) {

        this.repository = repository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
    }

    public Mono<Void> register(RegisterRequest request) {

        return repository.existsByUsername(request.username())
                .flatMap(exists -> {

                    if (exists) {
                        return Mono.error(
                                new IllegalArgumentException(
                                        "El usuario ya existe"
                                )
                        );
                    }

                    return Mono.fromCallable(() ->
                                    passwordEncoder.encode(request.password())
                            )
                            .subscribeOn(Schedulers.boundedElastic())
                            .flatMap(encoded -> {

                                UserDocument user = new UserDocument(
                                        null,
                                        request.username(),
                                        encoded,
                                        Set.of(Role.CUSTOMER),
                                        true
                                );

                                return repository.save(user);
                            })
                            .then();
                });
    }

    public Mono<AuthResponse> login(LoginRequest request) {

        return repository.findByUsername(request.username())
                .switchIfEmpty(Mono.error(
                        new BadCredentialsException(
                                "Credenciales incorrectas"
                        )
                ))
                .flatMap(user ->
                        Mono.fromCallable(() ->
                                        passwordEncoder.matches(
                                                request.password(),
                                                user.password()
                                        )
                                )
                                .subscribeOn(Schedulers.boundedElastic())
                                .flatMap(valid -> {

                                    if (!valid || !user.enabled()) {
                                        return Mono.<AuthResponse>error(
                                                new BadCredentialsException("Credenciales incorrectas")
                                        );
                                    }

                                    return Mono.fromCallable(() ->
                                            new AuthResponse(
                                                    jwtService.generateToken(user),
                                                    "Bearer",
                                                    3600
                                            )
                                    );
                                })
                );
    }
}
