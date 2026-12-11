package demo.nulveriq.common;

import java.util.List;

/**
 * Layout of the zero-knowledge age credential: six BBS messages in a fixed order.
 * 0 issuer, 1 type, 2 expiry, 3 name, 4 birth date, 5 over 19. A shop is shown 0, 1, 2 and 5.
 * There is no serial number and no holder key. The expiry is the one value that two presentations share.
 */
public final class ZkAge {
    public static final String VCT = "urn:nulveriq:demo:age-zk";
    public static final List<Integer> DISCLOSED = List.of(0, 1, 2, 5);

    private ZkAge() {}

    public static List<String> messages(String issuerId, long expiresAt, String name, String birthDate, boolean adult) {
        return List.of("iss=" + issuerId, "vct=" + VCT, "exp=" + expiresAt,
                "name=" + name, "birth_date=" + birthDate, "age_over_19=" + adult);
    }

    /** What a shop requires to see. It builds these itself, so a holder cannot choose what is being proven. */
    public static List<String> required(String issuerId, long expiresAt) {
        return List.of("iss=" + issuerId, "vct=" + VCT, "exp=" + expiresAt, "age_over_19=true");
    }

    /** Binds a proof to one shop and one challenge. */
    public static String presentationHeader(String audience, String nonce) {
        return audience + "\n" + nonce;
    }
}
