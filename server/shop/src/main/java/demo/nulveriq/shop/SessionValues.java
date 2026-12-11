package demo.nulveriq.shop;

import demo.nulveriq.common.ApiException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.springframework.http.HttpStatus;
import org.springframework.web.util.WebUtils;

final class SessionValues {
    static final String USER = "user";
    static final String CREDENTIAL = "credential";
    static final String REGISTRATION = "registration";
    static final String ASSERTION = "assertion";
    static final String AGE_NONCE = "ageNonce";
    static final String ADULT_UNTIL = "adultUntil";
    static final String ADDITION = "passkeyAddition";
    static final String ENROLL_NONCE = "enrollNonce";
    static final String RECOVERY_NONCE = "recoveryNonce";
    static final String RECOVERY = "recovery";
    private static final String SIGNED_IN_AT = "signedInAt";
    private static final Duration RECENT = Duration.ofMinutes(5);

    private SessionValues() {}

    /** Reads and removes in one step, so a challenge or nonce can be answered once. */
    static <T> T consume(HttpServletRequest request, String name, Class<T> type) {
        HttpSession session = request.getSession(false);
        if (session == null) throw new ApiException(HttpStatus.UNAUTHORIZED, "no_pending_request");
        synchronized (WebUtils.getSessionMutex(session)) {
            Object value = session.getAttribute(name);
            session.removeAttribute(name);
            if (!type.isInstance(value)) throw new ApiException(HttpStatus.UNAUTHORIZED, "no_pending_request");
            return type.cast(value);
        }
    }

    static String requireUser(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        Object user = session == null ? null : session.getAttribute(USER);
        if (user == null) throw new ApiException(HttpStatus.UNAUTHORIZED, "login_required");
        return (String) user;
    }

    /** A new session on every login: anything set before authentication does not carry over. */
    static void signIn(HttpServletRequest request, String userHandle, String credentialId, Clock clock) {
        HttpSession old = request.getSession(false);
        if (old != null) old.invalidate();
        HttpSession session = request.getSession(true);
        session.setAttribute(USER, userHandle);
        session.setAttribute(CREDENTIAL, credentialId);
        session.setAttribute(SIGNED_IN_AT, clock.instant());
    }

    static String credential(HttpServletRequest request) {
        requireUser(request);
        return (String) request.getSession().getAttribute(CREDENTIAL);
    }

    /** For changes to who can get into the account: an old session is not enough. */
    static String requireRecentLogin(HttpServletRequest request, Clock clock) {
        String user = requireUser(request);
        Object at = request.getSession().getAttribute(SIGNED_IN_AT);
        if (!(at instanceof Instant signedIn) || signedIn.plus(RECENT).isBefore(clock.instant())) {
            throw new ApiException(HttpStatus.FORBIDDEN, "reauth_required");
        }
        return user;
    }
}
