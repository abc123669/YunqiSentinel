package cn.yunqimc.sentinel.api.model;

import cn.yunqimc.sentinel.api.json.SentinelGson;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ApiContractTest {
    @Test
    void offlineIdentityIsNeverFederatable() {
        PlayerIdentity online = PlayerIdentity.online("069a79f4-44e9-4726-a5be-fca90e38aaf5", "Notch");
        PlayerIdentity offline = PlayerIdentity.offline("srv_local", "069a79f4-44e9-4726-a5be-fca90e38aaf5", "Notch");

        assertTrue(online.isFederatable());
        assertEquals("mojang:069a79f4-44e9-4726-a5be-fca90e38aaf5", online.canonicalKey());

        assertFalse(offline.isFederatable());
        assertEquals("offline:srv_local:069a79f4-44e9-4726-a5be-fca90e38aaf5", offline.canonicalKey());
    }

    @Test
    void forensicActionBitmasksAreUnique() {
        long seen = 0L;
        for (ForensicAction action : ForensicAction.values()) {
            long bit = action.bitMask();
            assertEquals(0L, seen & bit, "Duplicate bitmask for " + action);
            seen |= bit;
            assertEquals(action, ForensicAction.fromId(action.id()));
        }
    }

    @Test
    void recordRoundTripsViaGson() {
        PlayerIdentity id = PlayerIdentity.online("11111111-2222-3333-4444-555555555555", "YunqiAdmin");
        String json = SentinelGson.compact().toJson(id);
        PlayerIdentity parsed = SentinelGson.compact().fromJson(json, PlayerIdentity.class);
        assertEquals(id, parsed);
    }
}
