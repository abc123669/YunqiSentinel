package cn.yunqimc.sentinel.api.model;

public enum GovernanceRole {
    OWNER(5),
    STEWARD(4),
    REVIEWER(3),
    MODERATOR(2),
    MEMBER_SERVER(1),
    READONLY(0);

    private final int rank;

    GovernanceRole(int rank) {
        this.rank = rank;
    }

    public int rank() {
        return rank;
    }

    public boolean isAtLeast(GovernanceRole other) {
        return this.rank >= other.rank;
    }
}
