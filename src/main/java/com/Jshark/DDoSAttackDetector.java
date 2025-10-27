package com.Jshark;

import com.Jshark.detectors.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Logger;

/**
 * 增强的DDoS攻击检测器
 * 支持多种DDoS攻击类型检测和实时统计
 */
public class DDoSAttackDetector {
    
    private static final Logger logger = Logger.getLogger(DDoSAttackDetector.class.getName());
    
    // DDoS检测配置
    private DDoSConfig config;
    
    // 实时统计信息
    private Map<String, AttackStatistics> statisticsMap = new ConcurrentHashMap<>();
    private AtomicLong totalDDoSAttacks = new AtomicLong(0);
    private AtomicLong totalPacketsAnalyzed = new AtomicLong(0);
    
    // 攻击模式检测器
    private List<AttackPatternDetector> patternDetectors;
    
    // 具体的检测器实例
    private SYNFloodDetector synFloodDetector;
    private UDPFloodDetector udpFloodDetector;
    private HTTPFloodDetector httpFloodDetector;
    private ICMPFloodDetector icmpFloodDetector;
    private ReflectionAmplificationDetector reflectionAmplificationDetector;
    private SlowLorisDetector slowLorisDetector;
    private ApplicationLayerDetector applicationLayerDetector;
    
    public DDoSAttackDetector(DDoSConfig config) {
        this.config = config;
        initializePatternDetectors();
    }
    
    /**
     * 初始化攻击模式检测器
     */
    private void initializePatternDetectors() {
        patternDetectors = new ArrayList<>();
        
        // 创建具体的检测器实例
        synFloodDetector = new SYNFloodDetector(config);
        udpFloodDetector = new UDPFloodDetector(config);
        httpFloodDetector = new HTTPFloodDetector(config);
        icmpFloodDetector = new ICMPFloodDetector(config);
        reflectionAmplificationDetector = new ReflectionAmplificationDetector(config);
        slowLorisDetector = new SlowLorisDetector(config);
        applicationLayerDetector = new ApplicationLayerDetector(config);
        
        // 添加到检测器列表
        patternDetectors.add(synFloodDetector);
        patternDetectors.add(udpFloodDetector);
        patternDetectors.add(httpFloodDetector);
        patternDetectors.add(icmpFloodDetector);
        patternDetectors.add(reflectionAmplificationDetector);
        patternDetectors.add(slowLorisDetector);
        patternDetectors.add(applicationLayerDetector);
        
        logger.info("DDoS攻击检测器初始化完成，共加载 " + patternDetectors.size() + " 种攻击模式检测器");
    }
    
    /**
     * 分析数据包并检测DDoS攻击
     */
    public List<DDoSAttack> detectAttacks(List<PacketInfo> packets) {
        List<DDoSAttack> detectedAttacks = new ArrayList<>();
        
        if (packets == null || packets.isEmpty()) {
            return detectedAttacks;
        }
        
        totalPacketsAnalyzed.addAndGet(packets.size());
        
        // 按时间窗口分组数据包
        Map<String, List<PacketInfo>> timeWindowPackets = groupPacketsByTimeWindow(packets);
        
        // 集成各种攻击模式检测器
        detectedAttacks.addAll(synFloodDetector.detect(timeWindowPackets));
        detectedAttacks.addAll(udpFloodDetector.detect(timeWindowPackets));
        detectedAttacks.addAll(httpFloodDetector.detect(timeWindowPackets));
        detectedAttacks.addAll(icmpFloodDetector.detect(timeWindowPackets));
        detectedAttacks.addAll(reflectionAmplificationDetector.detect(timeWindowPackets));
        detectedAttacks.addAll(slowLorisDetector.detect(timeWindowPackets));
        detectedAttacks.addAll(applicationLayerDetector.detect(timeWindowPackets));
        
        // 更新统计信息
        updateStatistics(detectedAttacks);
        
        return detectedAttacks;
    }
    
    /**
     * 按时间窗口分组数据包
     */
    private Map<String, List<PacketInfo>> groupPacketsByTimeWindow(List<PacketInfo> packets) {
        Map<String, List<PacketInfo>> timeWindowPackets = new HashMap<>();
        long windowSize = config.getTimeWindowMs();
        
        for (PacketInfo packet : packets) {
            long timestamp = packet.getTimestamp();
            long windowStart = timestamp - (timestamp % windowSize);
            String windowKey = String.valueOf(windowStart);
            
            timeWindowPackets.computeIfAbsent(windowKey, k -> new ArrayList<>()).add(packet);
        }
        
        return timeWindowPackets;
    }
    
    /**
     * 更新统计信息
     */
    private void updateStatistics(List<DDoSAttack> attacks) {
        if (!attacks.isEmpty()) {
            totalDDoSAttacks.addAndGet(attacks.size());
        }
        
        for (DDoSAttack attack : attacks) {
            String targetIP = attack.getTargetIP();
            String attackType = attack.getAttackType();
            
            statisticsMap.computeIfAbsent(targetIP, k -> new AttackStatistics())
                .addAttack(attackType, attack.getSeverity());
        }
    }
    
    /**
     * 获取DDoS检测统计信息
     */
    public DDoSStatistics getStatistics() {
        DDoSStatistics stats = new DDoSStatistics();
        stats.setTotalAttacks(totalDDoSAttacks.get());
        stats.setTotalPacketsAnalyzed(totalPacketsAnalyzed.get());
        stats.setAttackStatistics(new HashMap<>(statisticsMap));
        
        // 计算攻击类型分布
        Map<String, Long> attackTypeDistribution = new HashMap<>();
        for (AttackStatistics targetStats : statisticsMap.values()) {
            targetStats.getAttackTypeCounts().forEach((type, count) -> {
                attackTypeDistribution.merge(type, count, Long::sum);
            });
        }
        stats.setAttackTypeDistribution(attackTypeDistribution);
        
        return stats;
    }
    
    /**
     * 获取特定目标的攻击统计
     */
    public AttackStatistics getTargetStatistics(String targetIP) {
        return statisticsMap.getOrDefault(targetIP, new AttackStatistics());
    }
    
    /**
     * 清除统计信息
     */
    public void clearStatistics() {
        statisticsMap.clear();
        totalDDoSAttacks.set(0);
        totalPacketsAnalyzed.set(0);
    }
    
    /**
     * 更新配置
     */
    public void updateConfig(DDoSConfig newConfig) {
        this.config = newConfig;
        
        // 重新初始化检测器
        patternDetectors.clear();
        initializePatternDetectors();
        
        logger.info("DDoS检测配置已更新");
    }
    
    /**
     * DDoS攻击信息类
     */
    public static class DDoSAttack {
        private String attackType;
        private String sourceIP;
        private String targetIP;
        private String severity;
        private long timestamp;
        private String description;
        private Map<String, Object> attackMetrics;
        
        public DDoSAttack(String attackType, String sourceIP, String targetIP, 
                         String severity, String description) {
            this.attackType = attackType;
            this.sourceIP = sourceIP;
            this.targetIP = targetIP;
            this.severity = severity;
            this.timestamp = System.currentTimeMillis();
            this.description = description;
            this.attackMetrics = new HashMap<>();
        }
        
        // Getters and setters
        public String getAttackType() { return attackType; }
        public String getSourceIP() { return sourceIP; }
        public String getTargetIP() { return targetIP; }
        public String getSeverity() { return severity; }
        public long getTimestamp() { return timestamp; }
        public String getDescription() { return description; }
        public Map<String, Object> getAttackMetrics() { return attackMetrics; }
        
        public void addMetric(String key, Object value) {
            attackMetrics.put(key, value);
        }
    }
    
    /**
     * 攻击统计信息类
     */
    public static class AttackStatistics {
        private Map<String, Long> attackTypeCounts = new HashMap<>();
        private Map<String, Long> severityCounts = new HashMap<>();
        private long totalAttacks = 0;
        private long firstAttackTime = 0;
        private long lastAttackTime = 0;
        
        public void addAttack(String attackType, String severity) {
            attackTypeCounts.merge(attackType, 1L, Long::sum);
            severityCounts.merge(severity, 1L, Long::sum);
            totalAttacks++;
            
            long currentTime = System.currentTimeMillis();
            if (firstAttackTime == 0) {
                firstAttackTime = currentTime;
            }
            lastAttackTime = currentTime;
        }
        
        // Getters
        public Map<String, Long> getAttackTypeCounts() { return attackTypeCounts; }
        public Map<String, Long> getSeverityCounts() { return severityCounts; }
        public long getTotalAttacks() { return totalAttacks; }
        public long getFirstAttackTime() { return firstAttackTime; }
        public long getLastAttackTime() { return lastAttackTime; }
    }
    
    /**
     * DDoS统计信息类
     */
    public static class DDoSStatistics {
        private long totalAttacks;
        private long totalPacketsAnalyzed;
        private Map<String, AttackStatistics> attackStatistics;
        private Map<String, Long> attackTypeDistribution;
        
        // Getters and setters
        public long getTotalAttacks() { return totalAttacks; }
        public void setTotalAttacks(long totalAttacks) { this.totalAttacks = totalAttacks; }
        
        public long getTotalPacketsAnalyzed() { return totalPacketsAnalyzed; }
        public void setTotalPacketsAnalyzed(long totalPacketsAnalyzed) { this.totalPacketsAnalyzed = totalPacketsAnalyzed; }
        
        public Map<String, AttackStatistics> getAttackStatistics() { return attackStatistics; }
        public void setAttackStatistics(Map<String, AttackStatistics> attackStatistics) { this.attackStatistics = attackStatistics; }
        
        public Map<String, Long> getAttackTypeDistribution() { return attackTypeDistribution; }
        public void setAttackTypeDistribution(Map<String, Long> attackTypeDistribution) { this.attackTypeDistribution = attackTypeDistribution; }
    }
    
    /**
     * 攻击模式检测器接口
     */
    public interface AttackPatternDetector {
        List<DDoSAttack> detect(Map<String, List<PacketInfo>> timeWindowPackets);
    }
}