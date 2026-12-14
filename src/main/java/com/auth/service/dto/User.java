package com.auth.service.dto;

import java.util.List;

public record User(

        String id,
        String username,
        String password,
        List<String> roles

) {
}
