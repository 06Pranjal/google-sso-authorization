package com.example.authsso;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdToken;
import com.google.api.client.googleapis.auth.oauth2.GoogleIdTokenVerifier;
import com.google.api.client.http.javanet.NetHttpTransport;
import com.google.api.client.json.jackson2.JacksonFactory;

import java.util.Base64;
import java.util.Collections;
import java.util.Map;

public class AuthHandler implements RequestHandler<Map<String, Object>, Map<String, Object>> {

    private static final String CLIENT_ID = System.getenv("GOOGLE_CLIENT_ID");
    private static final ObjectMapper mapper = new ObjectMapper();

    @Override
    public Map<String, Object> handleRequest(Map<String, Object> event, Context context) {

        try {
            String body = (String) event.get("body");

            Boolean isBase64Encoded = (Boolean) event.get("isBase64Encoded");
            if (Boolean.TRUE.equals(isBase64Encoded)) {
                body = new String(Base64.getDecoder().decode(body));
            }

            Map<String, String> request = mapper.readValue(body, Map.class);

            String idTokenString = request.get("idToken");
            if (idTokenString == null) {
                return unauthorized("Missing token");
            }

            GoogleIdTokenVerifier verifier = new GoogleIdTokenVerifier.Builder(
                    new NetHttpTransport(),
                    JacksonFactory.getDefaultInstance()
            )
                    .setAudience(Collections.singletonList(CLIENT_ID))
                    .build();

            GoogleIdToken idToken = verifier.verify(idTokenString);

            if (idToken == null) {
                return unauthorized("Invalid token");
            }

            GoogleIdToken.Payload payload = idToken.getPayload();

            return Map.of(
                    "statusCode", 200,
                    "body", mapper.writeValueAsString(
                            Map.of(
                                    "email", payload.getEmail(),
                                    "name", payload.get("name")
                            )
                    )
            );

        } catch (Exception e) {
            context.getLogger().log("ERROR: " + e.getMessage());
            return unauthorized("Authentication failed");
        }
    }

    private Map<String, Object> unauthorized(String message) {
        return Map.of(
                "statusCode", 401,
                "body", message
        );
    }
}
