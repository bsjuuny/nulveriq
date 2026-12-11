package demo.nulveriq.common;

import java.nio.charset.StandardCharsets;

/**
 * A delivery address is encrypted with a key that is never stored whole: it is the XOR of two random
 * halves, one sealed to the carrier and one to the custodian. Either half alone says nothing about the key.
 */
public final class SplitKey {
    public static final byte[] CARRIER_INFO = "nq-delivery-v2/carrier".getBytes(StandardCharsets.UTF_8);
    public static final byte[] CUSTODIAN_INFO = "nq-delivery-v2/custodian".getBytes(StandardCharsets.UTF_8);

    private SplitKey() {}

    /** Binds every part to one shop and one order, so nothing can be moved to another. */
    public static byte[] aad(String shopOrigin, String orderRef) {
        return (shopOrigin + "|" + orderRef).getBytes(StandardCharsets.UTF_8);
    }
}
