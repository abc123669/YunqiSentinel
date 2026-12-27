package cn.yunqimc.sentinel.velocity;

import cn.yunqimc.sentinel.api.model.ConsentTier;
import cn.yunqimc.sentinel.api.model.IpCategory;
import cn.yunqimc.sentinel.api.model.IpRiskVerdict;
import cn.yunqimc.sentinel.api.model.RiskProfile;
import cn.yunqimc.sentinel.api.model.WantedLevel;
import cn.yunqimc.sentinel.client.HubHealth;
import cn.yunqimc.sentinel.client.RegistrationResult;
import cn.yunqimc.sentinel.client.SthVerificationResult;
import cn.yunqimc.sentinel.client.UpdateChecker;
import cn.yunqimc.sentinel.ipdb.DualStackIpIndex;
import cn.yunqimc.sentinel.ipdb.IpIntelService;
import net.kyori.adventure.text.Component;
import net.kyori.adventure.text.minimessage.MiniMessage;
import net.kyori.adventure.text.minimessage.tag.resolver.Placeholder;
import net.kyori.adventure.text.minimessage.tag.resolver.TagResolver;

import java.util.Collection;
import java.util.Locale;
import java.util.Objects;
import java.util.stream.Collectors;

/**
 * Bilingual ({@code zh_CN} / {@code en_US}) Adventure MiniMessage renderer for the Velocity edge adapter.
 *
 * <p>Every untrusted or dynamic string (player names, IPs, ASN organizations, Hub errors,
 * explanations, URLs, feed names) is interpolated exclusively via {@link Placeholder#unparsed(String, String)}
 * to prevent MiniMessage tag injection.
 */
public final class VelocityMessages {

    private static final MiniMessage MM = MiniMessage.miniMessage();
    private static final String PREFIX = "<gradient:#38bdf8:#818cf8><bold>YunqiSentinel</bold></gradient> <dark_gray>»</dark_gray> ";

    private VelocityMessages() {}

    public static Component render(String template, TagResolver... resolvers) {
        return MM.deserialize(template, TagResolver.resolver(resolvers));
    }

    public static Component noPermission(VelocityConfig config) {
        String tpl = config.isChinese()
                ? PREFIX + "<red>权限不足：需要 <gold><perm></gold> 权限。</red>"
                : PREFIX + "<red>Insufficient permission: requires <gold><perm></gold>.</red>";
        return render(tpl, Placeholder.unparsed("perm", YsProxyCommand.ADMIN_PERMISSION));
    }

    public static Component usage(VelocityConfig config) {
        if (config.isChinese()) {
            return render(
                    PREFIX + "<white>Velocity 边缘防护指令帮助</white>\n"
                            + "<gray>  • </gray><aqua>/ysproxy status</aqua> <dark_gray>-</dark_gray> <gray>查看边缘节点状态、官方情报、IP库与联防状态</gray>\n"
                            + "<gray>  • </gray><aqua>/ysproxy intel \\<status|refresh|on|off|reset-pin></aqua> <dark_gray>-</dark_gray> <gray>管理官方签名风险情报（只读零上传）</gray>\n"
                            + "<gray>  • </gray><aqua>/ysproxy doctor</aqua> <dark_gray>-</dark_gray> <gray>运行自检（配置/密钥/官方情报/IP库/Hub连通性/STH）</gray>\n"
                            + "<gray>  • </gray><aqua>/ysproxy ip \\<address></aqua> <dark_gray>-</dark_gray> <gray>查询 IPv4/IPv6 离线情报与边缘策略</gray>\n"
                            + "<gray>  • </gray><aqua>/ysproxy ip refresh</aqua> <dark_gray>-</dark_gray> <gray>立即异步刷新开放 IP 情报源</gray>\n"
                            + "<gray>  • </gray><aqua>/ysproxy join \\<hubUrl> \\<enrollmentToken></aqua> <dark_gray>-</dark_gray> <gray>加入联防 Hub</gray>\n"
                            + "<gray>  • </gray><aqua>/ysproxy reload</aqua> <dark_gray>-</dark_gray> <gray>重载 velocity-config.json 与运行组件</gray>"
            );
        }
        return render(
                PREFIX + "<white>Velocity Edge Protection Commands</white>\n"
                        + "<gray>  • </gray><aqua>/ysproxy status</aqua> <dark_gray>-</dark_gray> <gray>Show edge node, official intel, IPDB, and federation status</gray>\n"
                        + "<gray>  • </gray><aqua>/ysproxy intel \\<status|refresh|on|off|reset-pin></aqua> <dark_gray>-</dark_gray> <gray>Manage official signed risk intel (pull-only, zero upload)</gray>\n"
                        + "<gray>  • </gray><aqua>/ysproxy doctor</aqua> <dark_gray>-</dark_gray> <gray>Run self-diagnostics (config/keys/intel/IPDB/Hub/STH)</gray>\n"
                        + "<gray>  • </gray><aqua>/ysproxy ip \\<address></aqua> <dark_gray>-</dark_gray> <gray>Query offline IPv4/IPv6 intel & edge policy</gray>\n"
                        + "<gray>  • </gray><aqua>/ysproxy ip refresh</aqua> <dark_gray>-</dark_gray> <gray>Trigger async refresh of open IP feeds</gray>\n"
                        + "<gray>  • </gray><aqua>/ysproxy join \\<hubUrl> \\<enrollmentToken></aqua> <dark_gray>-</dark_gray> <gray>Enroll with Federation Hub</gray>\n"
                        + "<gray>  • </gray><aqua>/ysproxy reload</aqua> <dark_gray>-</dark_gray> <gray>Reload velocity-config.json & services</gray>"
        );
    }

    /**
     * Transparent PreLogin kick screen for hard Spamhaus DROP / botnet netblock matches.
     */
    public static Component preLoginDropKick(IpRiskVerdict verdict, VelocityConfig config) {
        Objects.requireNonNull(verdict, "verdict");
        String feeds = (verdict.matchedFeeds() == null || verdict.matchedFeeds().isEmpty())
                ? "spamhaus_drop"
                : String.join(", ", verdict.matchedFeeds());
        String appealHint = config.appealUrl().isEmpty()
                ? (config.isChinese() ? "请联系服务器管理员并提供上方网络前缀进行复核。" : "Contact the server administrator with the prefix above for review.")
                : config.appealUrl();

        if (config.isChinese()) {
            return render(
                    "<red><bold>YunqiSentinel 边缘防护 — 连接已拒绝</bold></red>\n\n"
                            + "<gray>原因：</gray><white>当前连接网络命中高危恶意网段（Spamhaus DROP / 僵尸网络）</white>\n"
                            + "<gray>网络前缀：</gray><yellow><prefix></yellow>  <gray>命中源：</gray><gold><feeds></gold>\n"
                            + "<gray>风险评分：</gray><red><score>/100</red>\n\n"
                            + "<gray>如确属误判，请通过以下渠道申诉：</gray>\n"
                            + "<aqua><appeal></aqua>",
                    Placeholder.unparsed("prefix", safe(verdict.normalizedPrefix(), "unknown")),
                    Placeholder.unparsed("feeds", feeds),
                    Placeholder.unparsed("score", Integer.toString(verdict.riskScore())),
                    Placeholder.unparsed("appeal", appealHint)
            );
        }
        return render(
                "<red><bold>YunqiSentinel Edge Protection — Connection Denied</bold></red>\n\n"
                        + "<gray>Reason: </gray><white>Source IP matched a high-confidence malicious netblock (Spamhaus DROP)</white>\n"
                        + "<gray>Prefix: </gray><yellow><prefix></yellow>  <gray>Feeds: </gray><gold><feeds></gold>\n"
                        + "<gray>Risk Score: </gray><red><score>/100</red>\n\n"
                        + "<gray>If you believe this is a false positive, appeal via:</gray>\n"
                        + "<aqua><appeal></aqua>",
                Placeholder.unparsed("prefix", safe(verdict.normalizedPrefix(), "unknown")),
                Placeholder.unparsed("feeds", feeds),
                Placeholder.unparsed("score", Integer.toString(verdict.riskScore())),
                Placeholder.unparsed("appeal", appealHint)
        );
    }

    /**
     * Staff alert for PreLogin flagged networks (Tor/VPN/Proxy/Datacenter or monitor-only DROP).
     */
    public static Component preLoginStaffAlert(
            String username,
            String ipAddress,
            IpRiskVerdict verdict,
            EdgePolicyEvaluator.IpPolicyDecision decision,
            VelocityConfig config
    ) {
        String catLabels = formatCategories(decision.flaggedCategories(), config.isChinese());
        String asnLabel = verdict.asn() > 0
                ? ("AS" + verdict.asn() + (verdict.asnOrg().isBlank() ? "" : " " + verdict.asnOrg()))
                : (config.isChinese() ? "未知 ASN" : "Unknown ASN");
        String country = safe(verdict.countryCode(), "--");
        String sharedNote = decision.protectedSharedNetwork()
                ? (config.isChinese() ? " [共享网络/加速器]" : " [Shared/Accelerator]")
                : "";
        boolean blocked = decision.action() == EdgePolicyEvaluator.IpAction.DENY_HARD;

        if (config.isChinese()) {
            String badge = blocked ? "<red>[边缘拦截]</red>" : "<yellow>[边缘提醒]</yellow>";
            return render(
                    PREFIX + badge + " <white><user></white> <gray>(<ip>)</gray> "
                            + "<gold><cats></gold><gray><shared></gray> "
                            + "<dark_gray>|</dark_gray> <gray>风险:</gray> <red><score></red> "
                            + "<dark_gray>|</dark_gray> <gray><asn> (<cc>)</gray>",
                    Placeholder.unparsed("user", safe(username, "unknown")),
                    Placeholder.unparsed("ip", safe(ipAddress, "unknown")),
                    Placeholder.unparsed("cats", catLabels),
                    Placeholder.unparsed("shared", sharedNote),
                    Placeholder.unparsed("score", Integer.toString(verdict.riskScore())),
                    Placeholder.unparsed("asn", asnLabel),
                    Placeholder.unparsed("cc", country)
            );
        }
        String badge = blocked ? "<red>[EDGE DENY]</red>" : "<yellow>[EDGE ALERT]</yellow>";
        return render(
                PREFIX + badge + " <white><user></white> <gray>(<ip>)</gray> "
                        + "<gold><cats></gold><gray><shared></gray> "
                        + "<dark_gray>|</dark_gray> <gray>Risk:</gray> <red><score></red> "
                        + "<dark_gray>|</dark_gray> <gray><asn> (<cc>)</gray>",
                Placeholder.unparsed("user", safe(username, "unknown")),
                Placeholder.unparsed("ip", safe(ipAddress, "unknown")),
                Placeholder.unparsed("cats", catLabels),
                Placeholder.unparsed("shared", sharedNote),
                Placeholder.unparsed("score", Integer.toString(verdict.riskScore())),
                Placeholder.unparsed("asn", asnLabel),
                Placeholder.unparsed("cc", country)
        );
    }

    /**
     * Transparent Adventure MiniMessage kick screen when federated Wanted Level meets/exceeds threshold.
     */
    public static Component wantedLevelKick(
            String username,
            RiskProfile profile,
            EdgePolicyEvaluator.WantedPolicyDecision decision,
            VelocityConfig config
    ) {
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(decision, "decision");
        WantedLevel wl = decision.wantedLevel();
        String wlCode = "L" + wl.level() + " (" + (config.isChinese() ? wl.labelZh() : wl.labelEn()) + ")";
        String riskStr = String.format(Locale.ROOT, "%.1f", decision.dynamicRisk());
        String trustStr = String.format(Locale.ROOT, "%.1f", decision.trustScore());
        String uuidStr = profile.identity() != null ? profile.identity().uuid() : "";
        String appealInfo = config.effectiveAppealUrl().isEmpty()
                ? (config.isChinese()
                        ? "请凭您的 UUID 联系服务器管理团队或联盟仲裁通道提交申诉。"
                        : "Please contact the server staff or federation council with your UUID to appeal.")
                : config.effectiveAppealUrl();

        if (config.isChinese()) {
            return render(
                    "<red><bold>YunqiSentinel 联防边缘拦截 — 拒绝加入</bold></red>\n\n"
                            + "<gray>玩家：</gray><white><user></white> <dark_gray>(<uuid>)</dark_gray>\n"
                            + "<gray>通缉等级：</gray><red><bold><wanted></bold></red> <gray>(阈值 ≥ L<threshold>)</gray>\n"
                            + "<gray>动态风险：</gray><gold><risk></gold>  <gray>信任分：</gray><aqua><trust></aqua>\n"
                            + "<gray>有效记录：</gray><yellow><strikes></yellow> <gray>起（跨 <clusters> 个独立集群印证）</gray>\n"
                            + "<gray>判定说明：</gray><white><reason></white>\n\n"
                            + "<gray>如果您认为存在误判，您享有完全透明的独立复核与申诉权利：</gray>\n"
                            + "<aqua><appeal></aqua>",
                    Placeholder.unparsed("user", safe(username, "unknown")),
                    Placeholder.unparsed("uuid", safe(uuidStr, "unknown")),
                    Placeholder.unparsed("wanted", wlCode),
                    Placeholder.unparsed("threshold", Integer.toString(config.denyWantedLevelAtOrAbove())),
                    Placeholder.unparsed("risk", riskStr),
                    Placeholder.unparsed("trust", trustStr),
                    Placeholder.unparsed("strikes", Integer.toString(decision.activeStrikeCount())),
                    Placeholder.unparsed("clusters", Integer.toString(decision.corroboratingClusters())),
                    Placeholder.unparsed("reason", safe(decision.summaryReason(), wl.name())),
                    Placeholder.unparsed("appeal", appealInfo)
            );
        }
        return render(
                "<red><bold>YunqiSentinel Federation Edge — Join Denied</bold></red>\n\n"
                        + "<gray>Player: </gray><white><user></white> <dark_gray>(<uuid>)</dark_gray>\n"
                        + "<gray>Wanted Level: </gray><red><bold><wanted></bold></red> <gray>(Threshold ≥ L<threshold>)</gray>\n"
                        + "<gray>Dynamic Risk: </gray><gold><risk></gold>  <gray>Trust Score: </gray><aqua><trust></aqua>\n"
                        + "<gray>Active Strikes: </gray><yellow><strikes></yellow> <gray>(corroborated across <clusters> clusters)</gray>\n"
                        + "<gray>Reason: </gray><white><reason></white>\n\n"
                        + "<gray>If you believe this decision is inaccurate, you may submit a transparent appeal at:</gray>\n"
                        + "<aqua><appeal></aqua>",
                Placeholder.unparsed("user", safe(username, "unknown")),
                Placeholder.unparsed("uuid", safe(uuidStr, "unknown")),
                Placeholder.unparsed("wanted", wlCode),
                Placeholder.unparsed("threshold", Integer.toString(config.denyWantedLevelAtOrAbove())),
                Placeholder.unparsed("risk", riskStr),
                Placeholder.unparsed("trust", trustStr),
                Placeholder.unparsed("strikes", Integer.toString(decision.activeStrikeCount())),
                Placeholder.unparsed("clusters", Integer.toString(decision.corroboratingClusters())),
                Placeholder.unparsed("reason", safe(decision.summaryReason(), wl.name())),
                Placeholder.unparsed("appeal", appealInfo)
        );
    }

    public static Component wantedStaffAlert(
            String username,
            EdgePolicyEvaluator.WantedPolicyDecision decision,
            VelocityConfig config
    ) {
        WantedLevel wl = decision.wantedLevel();
        String wlCode = "L" + wl.level() + " " + (config.isChinese() ? wl.labelZh() : wl.labelEn());
        String riskStr = String.format(Locale.ROOT, "%.1f", decision.dynamicRisk());
        String trustStr = String.format(Locale.ROOT, "%.1f", decision.trustScore());
        boolean denied = decision.action() == EdgePolicyEvaluator.WantedAction.DENY_JOIN;

        if (config.isChinese()) {
            String badge = denied ? "<red>[联防拦截]</red>" : "<gold>[联防通缉提醒]</gold>";
            return render(
                    PREFIX + badge + " <white><user></white> <red><wanted></red> "
                            + "<dark_gray>|</dark_gray> <gray>风险:</gray> <gold><risk></gold> "
                            + "<gray>信任:</gray> <aqua><trust></aqua> "
                            + "<gray>记录:</gray> <yellow><strikes></yellow> <gray>(<clusters> 集群)</gray>",
                    Placeholder.unparsed("user", safe(username, "unknown")),
                    Placeholder.unparsed("wanted", wlCode),
                    Placeholder.unparsed("risk", riskStr),
                    Placeholder.unparsed("trust", trustStr),
                    Placeholder.unparsed("strikes", Integer.toString(decision.activeStrikeCount())),
                    Placeholder.unparsed("clusters", Integer.toString(decision.corroboratingClusters()))
            );
        }
        String badge = denied ? "<red>[FED DENY]</red>" : "<gold>[FED WATCH]</gold>";
        return render(
                PREFIX + badge + " <white><user></white> <red><wanted></red> "
                        + "<dark_gray>|</dark_gray> <gray>Risk:</gray> <gold><risk></gold> "
                        + "<gray>Trust:</gray> <aqua><trust></aqua> "
                        + "<gray>Strikes:</gray> <yellow><strikes></yellow> <gray>(<clusters> clusters)</gray>",
                Placeholder.unparsed("user", safe(username, "unknown")),
                Placeholder.unparsed("wanted", wlCode),
                Placeholder.unparsed("risk", riskStr),
                Placeholder.unparsed("trust", trustStr),
                Placeholder.unparsed("strikes", Integer.toString(decision.activeStrikeCount())),
                Placeholder.unparsed("clusters", Integer.toString(decision.corroboratingClusters()))
        );
    }

    public static Component statusReport(
            VelocityConfig config,
            String pluginVersion,
            String velocityVersion,
            boolean onlineMode,
            String serverKeyId,
            DualStackIpIndex index,
            int pendingSpoolCount,
            Long pinnedTreeSize,
            UpdateChecker.UpdateCheckResult updateResult
    ) {
        ConsentTier effectiveTier = config.effectiveConsentTier();
        String tierLabel = effectiveTier.name() + " ("
                + (config.isChinese() ? effectiveTier.labelZh() : effectiveTier.labelEn()) + ")";
        String fedState = config.isFederationActive()
                ? (config.isChinese() ? "已启用" : "Active")
                : (config.isChinese() ? "已关闭 (零外发本地模式)" : "Disabled (Zero-Egress Local Mode)");
        String sthInfo = pinnedTreeSize != null ? ("treeSize=" + pinnedTreeSize) : (config.isChinese() ? "未固定" : "Not pinned");
        String updateInfo = formatUpdateSummary(updateResult, config.isChinese());
        int totalRanges = index.ipv4CidrCount() + index.ipv6CidrCount()
                + index.ipv4AsnRangeCount() + index.ipv6AsnRangeCount();

        if (config.isChinese()) {
            return render(
                    PREFIX + "<white><bold>边缘防护节点状态</bold></white>\n"
                            + "<gray>  版本：</gray><aqua>v<ver></aqua> <dark_gray>(Velocity <velVer>, 在线验证: <online>)</dark_gray>\n"
                            + "<gray>  节点：</gray><white><server></white> <dark_gray>|</dark_gray> <gray>集群：</gray><white><cluster></white> <dark_gray>|</dark_gray> <gray>KeyID：</gray><yellow><keyId></yellow>\n"
                            + "<gray>  联防：</gray><gold><fedState></gold> <dark_gray>|</dark_gray> <gray>分级：</gray><aqua><tier></aqua>\n"
                            + "<gray>  Hub：</gray><white><hub></white> <dark_gray>|</dark_gray> <gray>STH：</gray><green><sth></green> <dark_gray>|</dark_gray> <gray>离线缓存队列：</gray><yellow><spool></yellow>\n"
                            + "<gray>  策略：</gray><gray>拦截 Spamhaus DROP=</gray><white><drop></white> <dark_gray>|</dark_gray> <gray>联防拒入阈值=</gray><red>L<denyLv></red> <dark_gray>|</dark_gray> <gray>外发审计=</gray><white><audit></white>\n"
                            + "<gray>  IPDB：</gray><green><ranges></green> <gray>条记录 (v4 CIDR: <v4>, v6 CIDR: <v6>, DROP ASN: <asnDrop>)</gray>\n"
                            + "<gray>  更新：</gray><white><update></white>",
                    Placeholder.unparsed("ver", safe(pluginVersion, "1.0.0")),
                    Placeholder.unparsed("velVer", safe(velocityVersion, "unknown")),
                    Placeholder.unparsed("online", onlineMode ? "ON" : "OFF"),
                    Placeholder.unparsed("server", config.serverName()),
                    Placeholder.unparsed("cluster", config.operatorClusterId()),
                    Placeholder.unparsed("keyId", safe(serverKeyId, "uninitialized")),
                    Placeholder.unparsed("fedState", fedState),
                    Placeholder.unparsed("tier", tierLabel),
                    Placeholder.unparsed("hub", safe(config.hubUrl(), "<未配置>")),
                    Placeholder.unparsed("sth", sthInfo),
                    Placeholder.unparsed("spool", Integer.toString(pendingSpoolCount)),
                    Placeholder.unparsed("drop", Boolean.toString(config.blockSpamhausDrop())),
                    Placeholder.unparsed("denyLv", Integer.toString(config.denyWantedLevelAtOrAbove())),
                    Placeholder.unparsed("audit", Boolean.toString(config.egressAuditEnabled())),
                    Placeholder.unparsed("ranges", Integer.toString(totalRanges)),
                    Placeholder.unparsed("v4", Integer.toString(index.ipv4CidrCount())),
                    Placeholder.unparsed("v6", Integer.toString(index.ipv6CidrCount())),
                    Placeholder.unparsed("asnDrop", Integer.toString(index.droppedAsnCount())),
                    Placeholder.unparsed("update", updateInfo)
            );
        }
        return render(
                PREFIX + "<white><bold>Velocity Edge Node Status</bold></white>\n"
                        + "<gray>  Version: </gray><aqua>v<ver></aqua> <dark_gray>(Velocity <velVer>, Online-Mode: <online>)</dark_gray>\n"
                        + "<gray>  Node: </gray><white><server></white> <dark_gray>|</dark_gray> <gray>Cluster: </gray><white><cluster></white> <dark_gray>|</dark_gray> <gray>KeyID: </gray><yellow><keyId></yellow>\n"
                        + "<gray>  Federation: </gray><gold><fedState></gold> <dark_gray>|</dark_gray> <gray>Tier: </gray><aqua><tier></aqua>\n"
                        + "<gray>  Hub: </gray><white><hub></white> <dark_gray>|</dark_gray> <gray>STH: </gray><green><sth></green> <dark_gray>|</dark_gray> <gray>Offline Spool: </gray><yellow><spool></yellow>\n"
                        + "<gray>  Policy: </gray><gray>blockSpamhausDrop=</gray><white><drop></white> <dark_gray>|</dark_gray> <gray>denyWantedLevelAtOrAbove=</gray><red>L<denyLv></red> <dark_gray>|</dark_gray> <gray>egressAudit=</gray><white><audit></white>\n"
                        + "<gray>  IPDB: </gray><green><ranges></green> <gray>entries (v4 CIDR: <v4>, v6 CIDR: <v6>, DROP ASN: <asnDrop>)</gray>\n"
                        + "<gray>  Update: </gray><white><update></white>",
                Placeholder.unparsed("ver", safe(pluginVersion, "1.0.0")),
                Placeholder.unparsed("velVer", safe(velocityVersion, "unknown")),
                Placeholder.unparsed("online", onlineMode ? "ON" : "OFF"),
                Placeholder.unparsed("server", config.serverName()),
                Placeholder.unparsed("cluster", config.operatorClusterId()),
                Placeholder.unparsed("keyId", safe(serverKeyId, "uninitialized")),
                Placeholder.unparsed("fedState", fedState),
                Placeholder.unparsed("tier", tierLabel),
                Placeholder.unparsed("hub", safe(config.hubUrl(), "<unconfigured>")),
                Placeholder.unparsed("sth", sthInfo),
                Placeholder.unparsed("spool", Integer.toString(pendingSpoolCount)),
                Placeholder.unparsed("drop", Boolean.toString(config.blockSpamhausDrop())),
                Placeholder.unparsed("denyLv", Integer.toString(config.denyWantedLevelAtOrAbove())),
                Placeholder.unparsed("audit", Boolean.toString(config.egressAuditEnabled())),
                Placeholder.unparsed("ranges", Integer.toString(totalRanges)),
                Placeholder.unparsed("v4", Integer.toString(index.ipv4CidrCount())),
                Placeholder.unparsed("v6", Integer.toString(index.ipv6CidrCount())),
                Placeholder.unparsed("asnDrop", Integer.toString(index.droppedAsnCount())),
                Placeholder.unparsed("update", updateInfo)
        );
    }

    public static Component ipLookupResult(
            String rawAddress,
            IpRiskVerdict verdict,
            EdgePolicyEvaluator.IpPolicyDecision decision,
            long elapsedMicros,
            VelocityConfig config
    ) {
        String cats = formatCategories(verdict.categories(), config.isChinese());
        String asn = verdict.asn() > 0
                ? ("AS" + verdict.asn() + (verdict.asnOrg().isBlank() ? "" : " (" + verdict.asnOrg() + ")"))
                : (config.isChinese() ? "未知" : "Unknown");
        String feeds = (verdict.matchedFeeds() == null || verdict.matchedFeeds().isEmpty())
                ? "-"
                : String.join(", ", verdict.matchedFeeds());
        String actionLabel = switch (decision.action()) {
            case DENY_HARD -> config.isChinese() ? "拒绝连接 (DENY_HARD)" : "DENY_HARD";
            case STAFF_WARN -> config.isChinese() ? "放行并提醒管理 (STAFF_WARN)" : "STAFF_WARN";
            case ALLOW -> config.isChinese() ? "直接放行 (ALLOW)" : "ALLOW";
        };

        if (config.isChinese()) {
            return render(
                    PREFIX + "<white>IP 情报查询：</white><aqua><ip></aqua> <dark_gray>(<us> µs)</dark_gray>\n"
                            + "<gray>  追踪前缀：</gray><yellow><prefix></yellow> <dark_gray>(<family>)</dark_gray>  <gray>国家/地区：</gray><white><cc></white>\n"
                            + "<gray>  ASN：</gray><white><asn></white>\n"
                            + "<gray>  分类：</gray><gold><cats></gold>\n"
                            + "<gray>  风险评分：</gray><red><score>/100</red>  <gray>共享网络：</gray><white><shared></white>  <gray>规避权重：</gray><aqua><mult></aqua>\n"
                            + "<gray>  命中源：</gray><gray><feeds></gray>\n"
                            + "<gray>  边缘策略：</gray><yellow><action></yellow> <dark_gray>(<reason>)</dark_gray>",
                    Placeholder.unparsed("ip", safe(rawAddress, "")),
                    Placeholder.unparsed("us", Long.toString(elapsedMicros)),
                    Placeholder.unparsed("prefix", safe(verdict.normalizedPrefix(), "-")),
                    Placeholder.unparsed("family", verdict.ipv6() ? "IPv6" : "IPv4"),
                    Placeholder.unparsed("cc", safe(verdict.countryCode(), "--")),
                    Placeholder.unparsed("asn", asn),
                    Placeholder.unparsed("cats", cats),
                    Placeholder.unparsed("score", Integer.toString(verdict.riskScore())),
                    Placeholder.unparsed("shared", Boolean.toString(verdict.sharedNetwork())),
                    Placeholder.unparsed("mult", String.format(Locale.ROOT, "%.2f", verdict.evasionWeightMultiplier())),
                    Placeholder.unparsed("feeds", feeds),
                    Placeholder.unparsed("action", actionLabel),
                    Placeholder.unparsed("reason", decision.reasonCode())
            );
        }
        return render(
                PREFIX + "<white>IP Intel Lookup: </white><aqua><ip></aqua> <dark_gray>(<us> µs)</dark_gray>\n"
                        + "<gray>  Prefix: </gray><yellow><prefix></yellow> <dark_gray>(<family>)</dark_gray>  <gray>Country: </gray><white><cc></white>\n"
                        + "<gray>  ASN: </gray><white><asn></white>\n"
                        + "<gray>  Categories: </gray><gold><cats></gold>\n"
                        + "<gray>  Risk Score: </gray><red><score>/100</red>  <gray>Shared Network: </gray><white><shared></white>  <gray>Evasion Weight: </gray><aqua><mult></aqua>\n"
                        + "<gray>  Matched Feeds: </gray><gray><feeds></gray>\n"
                        + "<gray>  Edge Policy: </gray><yellow><action></yellow> <dark_gray>(<reason>)</dark_gray>",
                Placeholder.unparsed("ip", safe(rawAddress, "")),
                Placeholder.unparsed("us", Long.toString(elapsedMicros)),
                Placeholder.unparsed("prefix", safe(verdict.normalizedPrefix(), "-")),
                Placeholder.unparsed("family", verdict.ipv6() ? "IPv6" : "IPv4"),
                Placeholder.unparsed("cc", safe(verdict.countryCode(), "--")),
                Placeholder.unparsed("asn", asn),
                Placeholder.unparsed("cats", cats),
                Placeholder.unparsed("score", Integer.toString(verdict.riskScore())),
                Placeholder.unparsed("shared", Boolean.toString(verdict.sharedNetwork())),
                Placeholder.unparsed("mult", String.format(Locale.ROOT, "%.2f", verdict.evasionWeightMultiplier())),
                Placeholder.unparsed("feeds", feeds),
                Placeholder.unparsed("action", actionLabel),
                Placeholder.unparsed("reason", decision.reasonCode())
        );
    }

    public static Component invalidIp(String rawAddress, VelocityConfig config) {
        String tpl = config.isChinese()
                ? PREFIX + "<red>无效的 IPv4/IPv6 地址字面量：</red><yellow><ip></yellow>"
                : PREFIX + "<red>Invalid IPv4/IPv6 address literal: </red><yellow><ip></yellow>";
        return render(tpl, Placeholder.unparsed("ip", safe(rawAddress, "")));
    }

    public static Component ipRefreshStarted(VelocityConfig config) {
        return render(config.isChinese()
                ? PREFIX + "<aqua>正在后台异步刷新开放 IP 情报源（不阻塞连接）...</aqua>"
                : PREFIX + "<aqua>Refreshing open IP intelligence feeds asynchronously in the background...</aqua>");
    }

    public static Component ipRefreshCompleted(IpIntelService.RefreshReport report, VelocityConfig config) {
        long ok = report.feedResults().stream()
                .filter(r -> r.status() == IpIntelService.FeedRefreshStatus.OK)
                .count();
        long notMod = report.feedResults().stream()
                .filter(r -> r.status() == IpIntelService.FeedRefreshStatus.NOT_MODIFIED)
                .count();
        long cached = report.feedResults().stream()
                .filter(r -> r.status() == IpIntelService.FeedRefreshStatus.CACHED_FALLBACK)
                .count();
        long failed = report.feedResults().stream()
                .filter(r -> r.status() == IpIntelService.FeedRefreshStatus.FAILED)
                .count();

        if (config.isChinese()) {
            return render(
                    PREFIX + "<green>IP 情报源刷新完成</green> <dark_gray>(耗时 <ms> ms, 内置种子 <seed> 条)</dark_gray>："
                            + " <green>更新 <ok></green> / <aqua>304未变 <nm></aqua> / <yellow>缓存回退 <cache></yellow> / <red>失败 <fail></red>",
                    Placeholder.unparsed("ms", Long.toString(report.elapsedMillis())),
                    Placeholder.unparsed("seed", Integer.toString(report.seedEntries())),
                    Placeholder.unparsed("ok", Long.toString(ok)),
                    Placeholder.unparsed("nm", Long.toString(notMod)),
                    Placeholder.unparsed("cache", Long.toString(cached)),
                    Placeholder.unparsed("fail", Long.toString(failed))
            );
        }
        return render(
                PREFIX + "<green>IP intelligence feeds refreshed</green> <dark_gray>(<ms> ms, <seed> seed entries)</dark_gray>:"
                        + " <green>OK <ok></green> / <aqua>304 <nm></aqua> / <yellow>Cached <cache></yellow> / <red>Failed <fail></red>",
                Placeholder.unparsed("ms", Long.toString(report.elapsedMillis())),
                Placeholder.unparsed("seed", Integer.toString(report.seedEntries())),
                Placeholder.unparsed("ok", Long.toString(ok)),
                Placeholder.unparsed("nm", Long.toString(notMod)),
                Placeholder.unparsed("cache", Long.toString(cached)),
                Placeholder.unparsed("fail", Long.toString(failed))
        );
    }

    public static Component joinUsage(VelocityConfig config) {
        return render(config.isChinese()
                ? PREFIX + "<yellow>用法：</yellow><aqua>/ysproxy join \\<hubUrl> \\<enrollmentToken></aqua>"
                : PREFIX + "<yellow>Usage: </yellow><aqua>/ysproxy join \\<hubUrl> \\<enrollmentToken></aqua>");
    }

    public static Component invalidHubUrl(String url, VelocityConfig config) {
        String tpl = config.isChinese()
                ? PREFIX + "<red>无效的 Hub URL（必须以 http:// 或 https:// 开头）：</red><yellow><url></yellow>"
                : PREFIX + "<red>Invalid Hub URL (must start with http:// or https://): </red><yellow><url></yellow>";
        return render(tpl, Placeholder.unparsed("url", safe(url, "")));
    }

    public static Component joinStarted(String hubUrl, VelocityConfig config) {
        String tpl = config.isChinese()
                ? PREFIX + "<aqua>正在向联防 Hub 注册本 Velocity 边缘节点：</aqua><white><url></white>..."
                : PREFIX + "<aqua>Enrolling this Velocity edge node with Federation Hub: </aqua><white><url></white>...";
        return render(tpl, Placeholder.unparsed("url", safe(hubUrl, "")));
    }

    public static Component joinResult(String hubUrl, RegistrationResult result, VelocityConfig config) {
        if (result.success()) {
            if (config.isChinese()) {
                return render(
                        PREFIX + "<green><bold>成功加入联防 Hub！</bold></green>\n"
                                + "<gray>  Hub 地址：</gray><aqua><url></aqua>\n"
                                + "<gray>  节点 KeyID：</gray><yellow><keyId></yellow>  <gray>Hub KeyID：</gray><yellow><hubKey></yellow>\n"
                                + "<gray>  配置已保存：</gray><white>federationEnabled=true, consentTier=<tier></white>",
                        Placeholder.unparsed("url", safe(hubUrl, "")),
                        Placeholder.unparsed("keyId", safe(result.serverKeyId(), "")),
                        Placeholder.unparsed("hubKey", safe(result.hubKeyId(), "-")),
                        Placeholder.unparsed("tier", config.consentTier().name())
                );
            }
            return render(
                    PREFIX + "<green><bold>Successfully enrolled with Federation Hub!</bold></green>\n"
                            + "<gray>  Hub URL: </gray><aqua><url></aqua>\n"
                            + "<gray>  Node KeyID: </gray><yellow><keyId></yellow>  <gray>Hub KeyID: </gray><yellow><hubKey></yellow>\n"
                            + "<gray>  Saved Config: </gray><white>federationEnabled=true, consentTier=<tier></white>",
                    Placeholder.unparsed("url", safe(hubUrl, "")),
                    Placeholder.unparsed("keyId", safe(result.serverKeyId(), "")),
                    Placeholder.unparsed("hubKey", safe(result.hubKeyId(), "-")),
                    Placeholder.unparsed("tier", config.consentTier().name())
            );
        }
        String tpl = config.isChinese()
                ? PREFIX + "<red>加入联防 Hub 失败（HTTP <code>）：</red><white><msg></white>"
                : PREFIX + "<red>Federation Hub enrollment failed (HTTP <code>): </red><white><msg></white>";
        return render(
                tpl,
                Placeholder.unparsed("code", Integer.toString(result.httpStatus())),
                Placeholder.unparsed("msg", safe(result.message(), "Unknown error"))
        );
    }

    public static Component reloadSuccess(VelocityConfig config) {
        String tpl = config.isChinese()
                ? PREFIX + "<green>已重载 velocity-config.json</green> <dark_gray>(federationEnabled=<fed>, tier=<tier>, deny≥L<lv>)</dark_gray>"
                : PREFIX + "<green>Reloaded velocity-config.json</green> <dark_gray>(federationEnabled=<fed>, tier=<tier>, deny≥L<lv>)</dark_gray>";
        return render(
                tpl,
                Placeholder.unparsed("fed", Boolean.toString(config.federationEnabled())),
                Placeholder.unparsed("tier", config.effectiveConsentTier().name()),
                Placeholder.unparsed("lv", Integer.toString(config.denyWantedLevelAtOrAbove()))
        );
    }

    public static Component reloadFailed(String error, VelocityConfig config) {
        String tpl = config.isChinese()
                ? PREFIX + "<red>重载配置失败：</red><white><err></white>"
                : PREFIX + "<red>Configuration reload failed: </red><white><err></white>";
        return render(tpl, Placeholder.unparsed("err", safe(error, "unknown error")));
    }

    public static Component intelStatus(
            VelocityConfig config,
            cn.yunqimc.sentinel.client.OfficialIntelClient.IntelStatusSnapshot st
    ) {
        String state = config.effectiveOfficialIntelEnabled()
                ? (config.isChinese() ? "已开启 (只读拉取、零上传)" : "ENABLED (Pull-Only, Zero Upload)")
                : (config.isUsingCustomSelfHostedHub()
                        ? (config.isChinese() ? "已自动停用 (自建 Hub 绝不回连)" : "AUTO-DISABLED (Self-Hosted Hub)")
                        : (config.isChinese() ? "已关闭" : "DISABLED"));
        String tpl = config.isChinese()
                ? PREFIX + "<white>官方签名风险情报：</white><aqua><state></aqua>\n"
                        + "<gray>  情报源：</gray><white><url></white> <dark_gray>|</dark_gray> <gray>信任模式：</gray><yellow><trust></yellow> (<kid>)\n"
                        + "<gray>  缓存条目：</gray><green><cnt></green> <dark_gray>|</dark_gray> <gray>STH：</gray><aqua><tree></aqua> <dark_gray>|</dark_gray> <gray>同步：</gray><white><sync></white> (<msg>)"
                : PREFIX + "<white>Official Signed Intel: </white><aqua><state></aqua>\n"
                        + "<gray>  Source: </gray><white><url></white> <dark_gray>|</dark_gray> <gray>Trust: </gray><yellow><trust></yellow> (<kid>)\n"
                        + "<gray>  Cached Entries: </gray><green><cnt></green> <dark_gray>|</dark_gray> <gray>STH: </gray><aqua><tree></aqua> <dark_gray>|</dark_gray> <gray>Sync: </gray><white><sync></white> (<msg>)";
        return render(
                tpl,
                Placeholder.unparsed("state", state),
                Placeholder.unparsed("url", config.officialIntelHubUrl()),
                Placeholder.unparsed("trust", st != null ? st.trustMode().name() : "UNPINNED"),
                Placeholder.unparsed("kid", st != null && !st.pinnedHubKeyId().isEmpty() ? st.pinnedHubKeyId() : "-"),
                Placeholder.unparsed("cnt", st != null ? Integer.toString(st.cachedEntryCount()) : "0"),
                Placeholder.unparsed("tree", st != null ? Long.toString(st.auditTreeSize()) : "0"),
                Placeholder.unparsed("sync", st != null ? st.lastSyncStatus().name() : "DISABLED"),
                Placeholder.unparsed("msg", st != null ? safe(st.lastMessage(), "-") : "-")
        );
    }

    public static Component intelSyncResult(
            VelocityConfig config,
            cn.yunqimc.sentinel.client.OfficialIntelClient.SyncResult res
    ) {
        String tpl = res.ok()
                ? (config.isChinese()
                        ? PREFIX + "<green>官方签名风险情报同步完成 [<st>]：</green><white>条目=<cnt>, Hub=<kid>, treeSize=<tree></white> (<msg>)"
                        : PREFIX + "<green>Official signed intel synced [<st>]: </green><white>entries=<cnt>, hub=<kid>, treeSize=<tree></white> (<msg>)")
                : (config.isChinese()
                        ? PREFIX + "<yellow>官方签名风险情报未更新 [<st>]：</yellow><white><msg></white>"
                        : PREFIX + "<yellow>Official signed intel sync did not update [<st>]: </yellow><white><msg></white>");
        return render(
                tpl,
                Placeholder.unparsed("st", res.status().name()),
                Placeholder.unparsed("cnt", Integer.toString(res.entryCount())),
                Placeholder.unparsed("kid", safe(res.hubKeyId(), "-")),
                Placeholder.unparsed("tree", Long.toString(res.auditTreeSize())),
                Placeholder.unparsed("msg", safe(res.message(), "-"))
        );
    }

    public static Component intelToggled(VelocityConfig config, boolean enabled) {
        String tpl = enabled
                ? (config.isChinese()
                        ? PREFIX + "<green>已开启官方签名风险情报接收（只读零上传）并保存到 velocity-config.json。</green>"
                        : PREFIX + "<green>Enabled official signed risk intel (pull-only, zero upload) and saved velocity-config.json.</green>")
                : (config.isChinese()
                        ? PREFIX + "<green>已彻底关闭官方签名风险情报接收并保存到 velocity-config.json。</green>"
                        : PREFIX + "<green>Disabled official signed risk intel and saved velocity-config.json.</green>");
        return render(tpl);
    }

    public static Component intelPinReset(VelocityConfig config) {
        return render(config.isChinese()
                ? PREFIX + "<yellow>已清除官方情报本地 TOFU 公钥与 STH 固定记录，下次同步将重新验证并固定。</yellow>"
                : PREFIX + "<yellow>Cleared local official intel TOFU key & STH pin; next sync will re-verify and pin.</yellow>");
    }

    public static Component doctorStarted(VelocityConfig config) {
        return render(config.isChinese()
                ? PREFIX + "<aqua>正在运行 YunqiSentinel Velocity 边缘诊断...</aqua>"
                : PREFIX + "<aqua>Running YunqiSentinel Velocity edge diagnostics...</aqua>");
    }

    public static Component doctorReport(
            VelocityConfig config,
            boolean configReadable,
            boolean keypairSelfTestOk,
            String serverKeyId,
            boolean onlineMode,
            int ipdbRanges,
            long sampleLookupMicros,
            HubHealth hubHealth,
            SthVerificationResult sthResult,
            UpdateChecker.UpdateCheckResult updateResult
    ) {
        String okTag = "<green>[PASS]</green>";
        String warnTag = "<yellow>[WARN]</yellow>";
        String failTag = "<red>[FAIL]</red>";

        String cfgLine = (configReadable ? okTag : failTag) + " "
                + (config.isChinese() ? "配置文件 velocity-config.json" : "Configuration velocity-config.json");
        String keyLine = (keypairSelfTestOk ? okTag : failTag) + " "
                + (config.isChinese() ? "Ed25519 节点身份密钥自检: " : "Ed25519 identity self-test: ") + "<yellow><keyId></yellow>";
        String onlineLine = (onlineMode ? okTag : warnTag) + " "
                + (onlineMode
                        ? (config.isChinese() ? "代理处于正版在线验证模式 (可安全执行联防查询)" : "Proxy online-mode enabled (federated identity lookups active)")
                        : (config.isChinese() ? "代理处于离线模式 (已自动跳过联防 UUID 查询以防污染)" : "Proxy offline-mode detected (federated UUID lookups automatically bypassed)"));
        String ipdbLine = (ipdbRanges > 0 ? okTag : warnTag) + " "
                + (config.isChinese() ? "离线 IPDB 索引: <ranges> 条, 单次查表耗时 <us> µs" : "Offline IPDB index: <ranges> entries, lookup latency <us> µs");

        String hubLine;
        if (!config.isFederationActive()) {
            hubLine = okTag + " " + (config.isChinese()
                    ? "联防已关闭 (TIER_0_LOCAL_ONLY 零外发模式)"
                    : "Federation disabled (TIER_0_LOCAL_ONLY zero-egress mode)");
        } else if (hubHealth != null && hubHealth.isHealthy()) {
            hubLine = okTag + " " + (config.isChinese()
                    ? "Hub 连通正常 (<hubVer>, treeSize=<tree>, 节点数=<nodes>)"
                    : "Hub healthy (<hubVer>, treeSize=<tree>, servers=<nodes>)");
        } else {
            hubLine = warnTag + " " + (config.isChinese()
                    ? "Hub 暂不可达 (边缘节点自动保持离线降级运行)"
                    : "Hub unreachable (edge node operating safely in fail-open offline mode)");
        }

        String sthLine;
        if (!config.isFederationActive()) {
            sthLine = okTag + " " + (config.isChinese() ? "审计树一致性校验: 本地模式跳过" : "Audit STH verification: skipped in local mode");
        } else if (config.hubPublicKeyBase64().isEmpty()) {
            sthLine = warnTag + " " + (config.isChinese() ? "未配置 hubPublicKeyBase64，无法校验 STH 签名" : "hubPublicKeyBase64 not configured; STH verification skipped");
        } else if (sthResult != null && sthResult.isEquivocation()) {
            sthLine = failTag + " " + (config.isChinese() ? "检测到 Hub 审计日志分叉/篡改告警: <sthMsg>" : "Hub equivocation/tampering alert: <sthMsg>");
        } else if (sthResult != null && sthResult.verified()) {
            sthLine = okTag + " " + (config.isChinese() ? "RFC 9162 STH 验证通过: <sthMsg>" : "RFC 9162 STH verified: <sthMsg>");
        } else {
            sthLine = warnTag + " " + (config.isChinese() ? "STH 校验未完成: <sthMsg>" : "STH check incomplete: <sthMsg>");
        }

        String header = config.isChinese()
                ? PREFIX + "<white><bold>边缘诊断报告 (Doctor)</bold></white>"
                : PREFIX + "<white><bold>Edge Diagnostics Report (Doctor)</bold></white>";
        String updateLine = okTag + " " + (config.isChinese() ? "版本检查: <upd>" : "Update check: <upd>");

        String full = header + "\n  " + cfgLine + "\n  " + keyLine + "\n  " + onlineLine
                + "\n  " + ipdbLine + "\n  " + hubLine + "\n  " + sthLine + "\n  " + updateLine;

        return render(
                full,
                Placeholder.unparsed("keyId", safe(serverKeyId, "none")),
                Placeholder.unparsed("ranges", Integer.toString(ipdbRanges)),
                Placeholder.unparsed("us", Long.toString(sampleLookupMicros)),
                Placeholder.unparsed("hubVer", hubHealth != null ? safe(hubHealth.version(), "-") : "-"),
                Placeholder.unparsed("tree", hubHealth != null ? Long.toString(hubHealth.treeSize()) : "0"),
                Placeholder.unparsed("nodes", hubHealth != null ? Integer.toString(hubHealth.connectedServers()) : "0"),
                Placeholder.unparsed("sthMsg", sthResult != null ? safe(sthResult.message(), "-") : "-"),
                Placeholder.unparsed("upd", formatUpdateSummary(updateResult, config.isChinese()))
        );
    }

    public static String formatCategories(Collection<IpCategory> categories, boolean zh) {
        if (categories == null || categories.isEmpty()) {
            return zh ? "无" : "None";
        }
        return categories.stream()
                .map(c -> zh ? c.labelZh() : c.labelEn())
                .collect(Collectors.joining(", "));
    }

    private static String formatUpdateSummary(UpdateChecker.UpdateCheckResult result, boolean zh) {
        if (result == null) {
            return zh ? "检查中..." : "Checking...";
        }
        return switch (result.status()) {
            case UPDATE_AVAILABLE -> zh
                    ? "发现新版本 v" + result.latestVersion() + " (" + result.releaseUrl() + ")"
                    : "Update available: v" + result.latestVersion() + " (" + result.releaseUrl() + ")";
            case UP_TO_DATE -> zh
                    ? "已是最新版本 (v" + result.currentVersion() + ")"
                    : "Up to date (v" + result.currentVersion() + ")";
            case CHECK_FAILED -> zh
                    ? "暂未连接更新源 (" + safe(result.errorMessage(), "offline") + ")"
                    : "Check unavailable (" + safe(result.errorMessage(), "offline") + ")";
        };
    }

    private static String safe(String value, String fallback) {
        return (value == null || value.isBlank()) ? fallback : value;
    }
}
