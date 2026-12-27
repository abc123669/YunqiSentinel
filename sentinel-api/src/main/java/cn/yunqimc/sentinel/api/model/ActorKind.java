package cn.yunqimc.sentinel.api.model;

public enum ActorKind {
    PLAYER(0),
    ADMIN(1),
    CONSOLE(2),
    FAKE_PLAYER(3),
    CONTRAPTION(4),
    SYSTEM(5);

    private final int code;

    ActorKind(int code) {
        this.code = code;
    }

    public int code() {
        return code;
    }

    public boolean isAutomation() {
        return this == FAKE_PLAYER || this == CONTRAPTION || this == SYSTEM;
    }

    public boolean isPrivileged() {
        return this == ADMIN || this == CONSOLE;
    }

    public static ActorKind fromCode(int code) {
        for (ActorKind k : values()) {
            if (k.code == code) {
                return k;
            }
        }
        return SYSTEM;
    }
}
