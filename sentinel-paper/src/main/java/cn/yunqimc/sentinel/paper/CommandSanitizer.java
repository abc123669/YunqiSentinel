package cn.yunqimc.sentinel.paper;

import java.util.Locale;
import java.util.Set;

/**
 * Command normalization, privacy filtering, and behavioral classification for audit logging.
 *
 * <p>Guarantees:
 * <ul>
 *   <li>Strips leading {@code /} and plugin/vanilla namespace prefixes:
 *       {@code /minecraft:op Steve -> op}, {@code /bukkit:pl -> pl},
 *       {@code /worldedit:/set tnt -> /set}, {@code //set tnt -> /set}.</li>
 *   <li>STRICT PRIVACY: private messages ({@code /msg}, {@code /tell}, {@code /w}, {@code /r},
 *       {@code /whisper}, {@code /pm}, {@code /dm}, {@code /emsg}, {@code /epm}, {@code /mail}),
 *       party/guild/clan chat ({@code /party}, {@code /p}, {@code /guild}, {@code /g}, {@code /clan}),
 *       and authentication/password commands ({@code /login}, {@code /l}, {@code /register},
 *       {@code /reg}, {@code /changepassword}, {@code /cp}, {@code /authme}, {@code /email})
 *       are ALWAYS classified as {@link CommandClass#PRIVATE_IGNORED} and MUST NEVER be logged or tracked!</li>
 *   <li>Cleanly distinguishes benign staff moderation ({@code /ban}, {@code /kick}, {@code /mute},
 *       {@code /tp}) from dangerous high-impact commands ({@code /op}, {@code /fill}, {@code /summon},
 *       {@code //set}, {@code /lp}, {@code /npc}).</li>
 * </ul>
 */
public final class CommandSanitizer {

    public enum CommandClass {
        /** Private chat or password/auth command — MUST NEVER be captured or logged. */
        PRIVATE_IGNORED,
        /** High-impact or privilege-escalation command monitored for admin abuse. */
        DANGEROUS,
        /** Routine benign staff moderation command. */
        NORMAL_MODERATION,
        /** Ordinary gameplay or uncategorized command. */
        OTHER
    }

    public record ParsedCommand(
            String normalizedRoot,
            String normalizedCommandLine,
            CommandClass commandClass,
            boolean isPermissionCommand
    ) {
        public boolean isPrivate() {
            return commandClass == CommandClass.PRIVATE_IGNORED;
        }
    }

    private static final Set<String> PRIVATE_ROOTS = Set.of(
            // Direct / private messages (vanilla, EssentialsX, CMI, proxy aliases)
            "msg", "tell", "w", "r", "reply", "whisper", "m", "pm", "dm", "message",
            "emsg", "etell", "ewhisper", "ew", "em", "epm", "edm", "er", "ereply", "emessage",
            "mail", "tmsg", "teammsg", "tm",
            // Private group / party / guild / clan / ally chats
            "party", "p", "pc", "pchat",
            "guild", "g", "gc", "gchat",
            "clan", "allychat", "ac",
            // Authentication, password, recovery & 2FA commands
            "login", "l", "register", "reg", "unregister", "unreg", "logout",
            "changepassword", "changepass", "changepw", "chpass", "cpw", "cp",
            "resetpassword", "setpassword", "passwd", "password",
            "auth", "authme", "2fa", "totp", "pin",
            "email", "setemail", "addemail", "confirmemail", "recover", "recovery"
    );

    private static final Set<String> PERMISSION_ROOTS = Set.of(
            "op", "deop", "lp", "luckperms", "perm", "perms", "pex", "groupmanager", "manuadd", "manudel"
    );

    private static final Set<String> DANGEROUS_ROOTS = Set.of(
            "op", "deop", "fill", "setblock", "clone", "summon", "execute",
            "/set", "/replace", "/sphere", "/hsphere", "/cyl", "/hcyl", "/brush",
            "/paste", "/cut", "/regen", "/drain", "/fixlava", "/fixwater", "/pyramid",
            "/hpyramid", "/walls", "/faces", "/smooth", "/generate", "/deform", "/stack",
            "lp", "luckperms", "perm", "perms", "pex",
            "npc", "citizens", "mannequin",
            "stop", "restart", "reload", "rl", "save-off", "gamerule", "forceload", "worldborder",
            "give", "kill", "clear", "ban-ip", "pardon-ip", "whitelist"
    );

    private static final String REDACTED = "[REDACTED]";

    private static final Set<String> YS_COMMAND_ROOTS = Set.of(
            "ys", "yunqisentinel", "sentinel"
    );

    private static final Set<String> REPORT_COMMAND_ROOTS = Set.of(
            "report", "ysreport"
    );

    private static final Set<String> NORMAL_MODERATION_ROOTS = Set.of(
            "ban", "tempban", "unban", "pardon", "kick", "mute", "tempmute", "unmute",
            "warn", "tp", "teleport", "tphere", "tpo", "vanish", "v", "invsee", "echest",
            "endersee", "co", "coreprotect", "ys", "yunqisentinel", "sentinel", "report",
            "ysreport", "fly", "gamemode", "gm", "spectate", "freeze", "jail", "unjail",
            "clearchat", "slowchat", "helpop", "socialspy"
    );

    private CommandSanitizer() {}

    /**
     * Normalizes only the command root token (lowercase, single leading slash removed,
     * namespace prefix removed).
     *
     * <p>Examples:
     * <ul>
     *   <li>{@code "/minecraft:op Steve"} -> {@code "op"}</li>
     *   <li>{@code "/bukkit:pl"} -> {@code "pl"}</li>
     *   <li>{@code "/worldedit:/set tnt"} -> {@code "/set"}</li>
     *   <li>{@code "//set tnt"} -> {@code "/set"}</li>
     *   <li>{@code "minecraft:tell Bob hi"} -> {@code "tell"}</li>
     * </ul>
     */
    public static String normalizeRoot(String rawCommand) {
        if (rawCommand == null) {
            return "";
        }
        String trimmed = rawCommand.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        // Strip exactly one leading '/' so "//set" retains its WorldEdit marker "/set"
        if (trimmed.charAt(0) == '/') {
            trimmed = trimmed.substring(1);
        }
        if (trimmed.isEmpty()) {
            return "";
        }
        int space = trimmed.indexOf(' ');
        String firstToken = (space >= 0 ? trimmed.substring(0, space) : trimmed).toLowerCase(Locale.ROOT);
        int colon = firstToken.indexOf(':');
        if (colon >= 0 && colon + 1 < firstToken.length()) {
            firstToken = firstToken.substring(colon + 1);
        }
        return firstToken;
    }

    /**
     * Returns {@code true} if the command is private chat or authentication/password input
     * and MUST NEVER be logged or tracked.
     */
    public static boolean isPrivateCommand(String rawCommand) {
        String root = normalizeRoot(rawCommand);
        return root.isEmpty() || PRIVATE_ROOTS.contains(root);
    }

    /**
     * Parses, normalizes, and classifies a raw command line. For {@link CommandClass#PRIVATE_IGNORED},
     * {@code normalizedCommandLine} is ALWAYS returned as empty string so secrets never propagate.
     */
    public static ParsedCommand parse(String rawCommand) {
        String root = normalizeRoot(rawCommand);
        if (root.isEmpty() || PRIVATE_ROOTS.contains(root)) {
            return new ParsedCommand(root, "", CommandClass.PRIVATE_IGNORED, false);
        }

        String trimmed = rawCommand.trim();
        if (trimmed.charAt(0) == '/') {
            trimmed = trimmed.substring(1);
        }
        int space = trimmed.indexOf(' ');
        String args = space >= 0 ? trimmed.substring(space).trim() : "";
        String sanitizedArgs = redactSensitiveArgs(root, args);
        String normalizedLine = sanitizedArgs.isEmpty() ? root : (root + " " + sanitizedArgs);
        if (normalizedLine.length() > 256) {
            normalizedLine = normalizedLine.substring(0, 256) + "...";
        }

        boolean isPerm = PERMISSION_ROOTS.contains(root);
        CommandClass clazz;
        if (DANGEROUS_ROOTS.contains(root)) {
            clazz = CommandClass.DANGEROUS;
        } else if (NORMAL_MODERATION_ROOTS.contains(root)) {
            clazz = CommandClass.NORMAL_MODERATION;
        } else {
            clazz = CommandClass.OTHER;
        }
        return new ParsedCommand(root, normalizedLine, clazz, isPerm);
    }

    /**
     * Redacts enrollment tokens in {@code ys/yunqisentinel/sentinel join ...} and appeal tokens
     * in {@code report/ysreport appeal ...} BEFORE the command line can ever enter {@code .yqseg}
     * forensics or signed {@code EvidenceBundle}s.
     */
    private static String redactSensitiveArgs(String normalizedRoot, String args) {
        if (args == null || args.isEmpty()) {
            return "";
        }
        String[] tokens = args.split("\\s+");
        if (tokens.length == 0) {
            return "";
        }
        if (YS_COMMAND_ROOTS.contains(normalizedRoot) && "join".equalsIgnoreCase(tokens[0])) {
            if (tokens.length >= 3) {
                tokens[2] = REDACTED;
            } else if (tokens.length == 2) {
                String lowerArg = tokens[1].toLowerCase(Locale.ROOT);
                if (!lowerArg.startsWith("http://") && !lowerArg.startsWith("https://")) {
                    tokens[1] = REDACTED;
                }
            }
            return String.join(" ", tokens);
        }
        if (REPORT_COMMAND_ROOTS.contains(normalizedRoot) && "appeal".equalsIgnoreCase(tokens[0])) {
            if (tokens.length >= 3) {
                tokens[2] = REDACTED;
            }
            return String.join(" ", tokens);
        }
        return args;
    }
}
