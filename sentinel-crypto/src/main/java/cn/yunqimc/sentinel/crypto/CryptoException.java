package cn.yunqimc.sentinel.crypto;

/**
 * Unchecked exception representing cryptographic, key-management, or verification failures.
 */
public class CryptoException extends RuntimeException {
    public CryptoException(String message) {
        super(message);
    }

    public CryptoException(String message, Throwable cause) {
        super(message, cause);
    }
}
