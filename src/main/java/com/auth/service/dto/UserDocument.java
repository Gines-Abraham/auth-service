package com.auth.service.dto;

import com.auth.service.domain.Role;
import org.springframework.data.annotation.Id;
import org.springframework.data.mongodb.core.mapping.Document;
import org.springframework.stereotype.Indexed;

import java.util.Set;

@Document(collection = "users")
public record UserDocument(

        @Id
        String id,
        String username,
        String password,
        Set<Role> roles,
        boolean enabled

) {
}