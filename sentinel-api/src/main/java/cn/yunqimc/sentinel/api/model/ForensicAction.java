package cn.yunqimc.sentinel.api.model;

/**
 * Forensic event actions encoded as 6-bit IDs (0..63) for exact 64-bit block bitmask pruning.
 */
public enum ForensicAction {
    BLOCK_BREAK(0, false, "破坏方块", "Block Break"),
    BLOCK_PLACE(1, false, "放置方块", "Block Place"),
    CONTAINER_OPEN(2, true, "打开容器", "Container Open"),
    CONTAINER_TAKE(3, true, "取走物品", "Container Take"),
    CONTAINER_PUT(4, true, "放入物品", "Container Put"),
    EXPLOSION(5, true, "爆炸破坏", "Explosion"),
    TNT_PRIME(6, true, "点燃 TNT", "TNT Prime"),
    ENTITY_SPAWN(7, false, "生成实体", "Entity Spawn"),
    ENTITY_KILL(8, false, "击杀实体", "Entity Kill"),
    NPC_MANNEQUIN_SPAWN(9, true, "生成 NPC/人偶/盔甲架", "NPC / ArmorStand / Mannequin Spawn"),
    ADMIN_COMMAND(10, true, "管理命令", "Admin Command"),
    PERMISSION_CHANGE(11, true, "权限变更", "Permission Change"),
    BULK_EDIT(12, true, "批量编辑 (WE/Axiom)", "Bulk Edit"),
    CONTRAPTION_BURST(13, false, "机械/自动化活动", "Automation / Contraption Burst"),
    SIGN_EDIT(14, true, "告示牌编辑", "Sign Edit"),
    FIRE_LAVA_PLACE(15, true, "放置岩浆/点火", "Fire / Lava Place"),
    PLAYER_JOIN(16, true, "玩家加入", "Player Join"),
    PLAYER_QUIT(17, true, "玩家退出", "Player Quit"),
    EMERGENCY_BRAKE(18, true, "紧急制止触发", "Emergency Brake Triggered"),
    PISTON_CYCLE(19, false, "活塞运动", "Piston Activity"),
    DISPENSER_TRIGGER(20, false, "发射器触发", "Dispenser Trigger");

    private final int id;
    private final boolean bypassCoalesce;
    private final String labelZh;
    private final String labelEn;

    ForensicAction(int id, boolean bypassCoalesce, String labelZh, String labelEn) {
        this.id = id;
        this.bypassCoalesce = bypassCoalesce;
        this.labelZh = labelZh;
        this.labelEn = labelEn;
    }

    public int id() {
        return id;
    }

    public long bitMask() {
        return 1L << id;
    }

    public boolean bypassCoalesce() {
        return bypassCoalesce;
    }

    public String labelZh() {
        return labelZh;
    }

    public String labelEn() {
        return labelEn;
    }

    public static ForensicAction fromId(int id) {
        for (ForensicAction action : values()) {
            if (action.id == id) {
                return action;
            }
        }
        return BLOCK_BREAK;
    }
}
