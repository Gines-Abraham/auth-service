package com.auth.service.infrastructure.repository;

import com.auth.service.dto.UserDocument;
import org.springframework.data.mongodb.repository.ReactiveMongoRepository;
import reactor.core.publisher.Mono;

public interface UserRepository extends ReactiveMongoRepository<UserDocument, String> {

    Mono<UserDocument> findByUsername(String username);

    Mono<Boolean> existsByUsername(String username);
}
