package cn.yunqimc.sentinel.forensics;

import cn.yunqimc.sentinel.api.model.ForensicAction;

import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;

/**
 * Determines which forensic events MUST NEVER be coalesced.
 * <p>
 * Never coalesces:
 * - Containers (chest, barrel, shulker_box, trapped_chest, ender_chest, hopper, item_vault, storage)
 * - High-value blocks (beacon, spawner, dragon_egg, diamond_block, netherite_block, ancient_debris, sign, head, skull)
 * - Actions with {@link ForensicAction#bypassCoalesce()} == true
 * - Events flagged {@link PosPacking#FLAG_CROSS_CLAIM}
 */
public final class ForensicBypassPolicy {
    private static final String[] CONTAINER_TOKENS = {
            "chest",
            "barrel",
            "shulker_box",
            "trapped_chest",
            "ender_chest",
            "hopper",
            "item_vault",
            "storage",
            "furnace",
            "smoker",
            "brewing_stand",
            "crafter",
            "decorated_pot",
            "chiseled_bookshelf",
            "jukebox"
    };

    private static final String[] HIGH_VALUE_EXACT_OR_SUBSTR = {
            "beacon",
            "spawner",
            "dragon_egg",
            "diamond_block",
            "diamond_ore",
            "netherite",
            "ancient_debris",
            "skull",
            "conduit",
            "heavy_core",
            "enchanting_table",
            "lodestone",
            "respawn_anchor"
    };

    private final Set<String> extraBypassSubjects = new CopyOnWriteArraySet<>();

    public void addExtraBypassSubject(String subjectToken) {
        if (subjectToken != null && !subjectToken.isBlank()) {
            extraBypassSubjects.add(subjectToken.toLowerCase(Locale.ROOT));
        }
    }

    /**
     * Checks whether a block/item/entity subject key is a protected container or high-value block.
     */
    public boolean isBypassSubject(String subject) {
        if (subject == null || subject.isEmpty()) {
            return false;
        }
        String lower = subject.toLowerCase(Locale.ROOT);
        int colon = lower.indexOf(':');
        String namespace = colon >= 0 ? lower.substring(0, colon) : "";
        String path = colon >= 0 ? lower.substring(colon + 1) : lower;

        for (String token : CONTAINER_TOKENS) {
            if (path.contains(token) || (token.equals("storage") && namespace.contains("storage"))) {
                return true;
            }
        }

        for (String token : HIGH_VALUE_EXACT_OR_SUBSTR) {
            if (path.contains(token)) {
                return true;
            }
        }

        // TNT blocks/minecarts: never coalesce placed or broken TNT
        if (path.equals("tnt") || path.endsWith("_tnt") || path.startsWith("tnt_")) {
            return true;
        }

        // Signs: sign, oak_sign, oak_wall_sign, oak_hanging_sign, etc. (avoid false positives like "design")
        if (path.equals("sign") || path.endsWith("_sign") || path.contains("_sign_")) {
            return true;
        }

        // Player/mob heads: player_head, dragon_head, etc. (explicitly exclude piston_head!)
        if ((path.equals("head") || path.endsWith("_head") || path.contains("_wall_head"))
                && !path.equals("piston_head")) {
            return true;
        }

        for (String extra : extraBypassSubjects) {
            if (lower.contains(extra)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Evaluates the full bypass predicate for an event.
     */
    public boolean shouldBypass(ForensicAction action, String subject, int flags) {
        if ((flags & (PosPacking.FLAG_CROSS_CLAIM | PosPacking.FLAG_BYPASS_COALESCE)) != 0) {
            return true;
        }
        if (action != null && action.bypassCoalesce()) {
            return true;
        }
        return isBypassSubject(subject);
    }

    /**
     * Fast-path bypass check using cached subject-bypass bit.
     */
    public boolean shouldBypassFast(ForensicAction action, boolean subjectIsBypass, int flags) {
        return (flags & (PosPacking.FLAG_CROSS_CLAIM | PosPacking.FLAG_BYPASS_COALESCE)) != 0
                || (action != null && action.bypassCoalesce())
                || subjectIsBypass;
    }
}
