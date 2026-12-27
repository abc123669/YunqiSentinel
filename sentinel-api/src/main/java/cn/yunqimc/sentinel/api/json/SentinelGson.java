package cn.yunqimc.sentinel.api.json;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

/**
 * Shared Gson configuration across all YunqiSentinel modules.
 */
public final class SentinelGson {
    private static final Gson COMPACT = new GsonBuilder()
            .disableHtmlEscaping()
            .create();

    private static final Gson PRETTY = new GsonBuilder()
            .disableHtmlEscaping()
            .setPrettyPrinting()
            .create();

    private SentinelGson() {}

    public static Gson compact() {
        return COMPACT;
    }

    public static Gson pretty() {
        return PRETTY;
    }
}
