package com.auth.service.config;

import com.nimbusds.jose.jwk.RSAKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import com.nimbusds.jose.jwk.source.ImmutableJWKSet;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

@Configuration
public class JwtConfig {

    @Bean
    public JwtEncoder jwtEncoder(
            @Value("${bank.jwt.private-key}") Resource resource
    ) throws Exception {

        String pem;

        try (var input = resource.getInputStream()) {
            pem = new String(
                    input.readAllBytes(),
                    StandardCharsets.UTF_8
            );
        }

        String base64 = pem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replaceAll("\\s", "");

        byte[] decoded = Base64.getDecoder().decode(base64);

        KeyFactory factory = KeyFactory.getInstance("RSA");

        RSAPrivateKey privateKey =
                (RSAPrivateKey) factory.generatePrivate(
                        new PKCS8EncodedKeySpec(decoded)
                );

        RSAKey rsaKey = new RSAKey.Builder(
                java.security.KeyFactory.getInstance("RSA")
                        .generatePublic(
                                new java.security.spec.RSAPublicKeySpec(
                                        ((java.security.interfaces.RSAPrivateCrtKey)
                                                privateKey).getModulus(),
                                        ((java.security.interfaces.RSAPrivateCrtKey)
                                                privateKey).getPublicExponent()
                                )
                        )
                        instanceof java.security.interfaces.RSAPublicKey publicKey
                        ? publicKey
                        : null
        )
                .privateKey(privateKey)
                .keyID("bank-key-1")
                .build();

        return new NimbusJwtEncoder(
                new ImmutableJWKSet<>(new com.nimbusds.jose.jwk.JWKSet(rsaKey))
        );
    }
}
