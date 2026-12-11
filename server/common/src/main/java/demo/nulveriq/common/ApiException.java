package demo.nulveriq.common;

import org.springframework.http.HttpStatus;

/** Rejection with a stable machine-readable code. Messages never carry secrets or personal data. */
public class ApiException extends RuntimeException {
    private final HttpStatus status;
    private final String code;

    public ApiException(HttpStatus status, String code) {
        super(code);
        this.status = status;
        this.code = code;
    }

    public HttpStatus status() { return status; }
    public String code() { return code; }
}
