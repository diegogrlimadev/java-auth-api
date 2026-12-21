package com.diego.authapi.error;

import org.springframework.http.HttpStatus;

/** Erro de negócio cuja mensagem pode ser mostrada ao cliente. */
public class ApiException extends RuntimeException {

    private final HttpStatus status;

    public ApiException(HttpStatus status, String message) {
        super(message);
        this.status = status;
    }

    public HttpStatus status() {
        return status;
    }
}